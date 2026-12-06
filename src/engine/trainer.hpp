// CheatMagic - format des trainers autonomes.
//
// Un trainer = binaire "stub" (pré-compilé, sans dépendance) + configuration ajoutée à la fin :
//   [stub][charge utile][taille u64][magie "CMTRAIN1"]
// La charge utile v2 ajoute la couleur d'accent et un module de musique, la v3 un logo et une
// icône ; les versions précédentes restent lisibles.
#pragma once

#include "types.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace cm {

enum class HotKey : uint16_t {
    None = 0,
    F1 = 1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12,
    Num0 = 20, Num1, Num2, Num3, Num4, Num5, Num6, Num7, Num8, Num9,
    Key0 = 40, Key1, Key2, Key3, Key4, Key5, Key6, Key7, Key8, Key9,
    KeyA = 60, // ... KeyZ = 85
};
// Modificateurs : bits ajoutés à la touche (Ctrl+F1 = F1 | kHotkeyCtrl). Un raccourci ne se
// déclenche que si les modificateurs enfoncés sont exactement ceux demandés.
constexpr uint16_t kHotkeyCtrl = 0x100, kHotkeyAlt = 0x200, kHotkeyShift = 0x400;
constexpr uint16_t kHotkeyModMask = kHotkeyCtrl | kHotkeyAlt | kHotkeyShift;
constexpr HotKey hotkeyBase(HotKey k) { return static_cast<HotKey>(static_cast<uint16_t>(k) & 0xFF); }
constexpr uint16_t hotkeyMods(HotKey k) { return static_cast<uint16_t>(k) & kHotkeyModMask; }
// Sans touche, pas de raccourci : les modificateurs seuls donnent None.
constexpr HotKey makeHotkey(HotKey base, uint16_t mods)
{
    return hotkeyBase(base) == HotKey::None
               ? HotKey::None
               : static_cast<HotKey>(static_cast<uint16_t>(hotkeyBase(base)) | (mods & kHotkeyModMask));
}
bool hotkeyValid(HotKey k);
// "Ctrl+Maj+F1" ; modificateurs seuls avec hotkeyModsName ("" sans modificateur).
std::string hotkeyName(HotKey k);
std::string hotkeyModsName(uint16_t mods);
// Touches sans modificateur, None en tête.
std::vector<HotKey> allHotkeys();

enum class TrainerAction : uint8_t {
    ToggleFreeze = 0, // gèle / dégèle à la valeur donnée
    SetValue = 1,     // écrit la valeur une fois
    ToggleScript = 2, // active / désactive un script de patch
    AddValue = 3,     // ajoute la valeur (ex : +1000 or)
};
const char* trainerActionLabel(TrainerAction a);

struct TrainerCheat {
    std::string name;
    HotKey key = HotKey::None;
    TrainerAction action = TrainerAction::ToggleFreeze;
    std::string address; // expression
    ValueType type = ValueType::Int32;
    std::string value;
    bool hex = false;
    std::string script;
    Sign sign = Sign::Default; // lecture signée ou non des entiers (affichage après « ajouter »)
};

struct TrainerIcon {
    int size = 0;              // côté en pixels
    std::vector<uint8_t> bgra; // size * size * 4 octets
};

struct TrainerConfig {
    std::string title = "Trainer";
    std::string processName;
    std::string about;
    std::vector<TrainerCheat> cheats;
    // Interface graphique du trainer (format v2).
    uint32_t accent = 0x35E0FF;  // couleur d'accent 0xRRGGBB
    std::vector<uint8_t> music;  // module tracker (.xm / .mod / .s3m) joué en boucle, vide = silence
    // Format v3 : logo affiché en en-tête à la place du titre (RGBA, haut vers le bas).
    uint16_t bannerW = 0, bannerH = 0;
    std::vector<uint8_t> banner;
    // Icône personnalisée, une entrée par taille (pixels BGRA, haut vers le bas). Les tailles de
    // kTrainerIconSizes remplacent l'icône du .exe Windows ; seule la 48 px est embarquée dans la
    // charge utile (icône de la fenêtre sous Linux).
    std::vector<TrainerIcon> icons;
};

// Dimensions maximales du logo et tailles d'icône présentes dans le stub Windows.
constexpr int kTrainerBannerMaxW = 560;
constexpr int kTrainerBannerMaxH = 180;
constexpr int kTrainerIconSizes[] = {16, 32, 48, 64};
constexpr int kTrainerPayloadIcon = 48;

// Taille maximale du module embarqué.
constexpr size_t kMaxTrainerMusic = 32u << 20;

std::vector<uint8_t> serializeTrainer(const TrainerConfig& cfg);
std::optional<TrainerConfig> deserializeTrainer(const std::vector<uint8_t>& data);

// Concatène le stub et la configuration dans outPath (rendu exécutable sous Linux).
bool buildTrainer(const std::string& stubPath, const std::string& outPath, const TrainerConfig& cfg,
                  std::string* error);
// Remplace en place les icônes 32 bits d'un exécutable PE (même taille que celles du stub).
// Renvoie le nombre d'images remplacées.
int patchPeIcons(std::vector<uint8_t>& exe, const std::vector<TrainerIcon>& icons);
// Lit la configuration embarquée à la fin d'un exécutable.
std::optional<TrainerConfig> loadEmbeddedTrainer(const std::string& exePath);

} // namespace cm
