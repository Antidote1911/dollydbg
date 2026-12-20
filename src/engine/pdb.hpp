// DollyDbg - symboles et lignes de code source des fichiers PDB (programmes Windows, natifs ou sous Wine).
//
// Le fichier PDB d'un module est désigné par l'enregistrement CodeView (RSDS) de son répertoire de débogage :
// identifiant (GUID), âge et chemin au moment de la compilation. Il est cherché :
//   - au chemin enregistré (sous Wine, converti en chemin Linux : Z:\ → /, C:\ → <préfixe>/drive_c) ;
//   - à côté du module (nom enregistré, puis <module>.pdb) ;
//   - dans les dossiers de symboles : réglage de l'application, puis _NT_SYMBOL_PATH (dossiers et caches
//     « srv*cache*… »), à plat ou au format symstore (<nom.pdb>/<GUID><âge>/<nom.pdb>).
// Un fichier dont l'identifiant ne correspond pas est ignoré. Lecture : raw_pdb (third_party/raw_pdb).
#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cm {

class Process;

struct CodeViewInfo {
    std::array<uint8_t, 16> guid{};
    uint32_t age = 0;
    std::string path; // chemin du PDB à la compilation
    std::string guidText() const; // forme symstore : 32 chiffres hexadécimaux majuscules
};

struct PdbData {
    struct Function {
        uint32_t rva = 0, size = 0; // taille 0 : inconnue (symbole public seul)
        std::string name;
        uint32_t module = UINT32_MAX; // rang du module (fichier objet) qui la décrit ; UINT32_MAX : aucun
    };
    struct Line {
        uint32_t rva = 0;
        uint32_t file = 0; // indice dans files
        uint32_t line = 0; // 0 : fin de bloc (aucune ligne jusqu'au suivant)
    };
    struct AlignedFrame {
        uint32_t rva, length; // plage de validité de la règle FPO
        int32_t bias;         // aligner EBP + bias vers le bas avant les offsets des locales
        uint32_t alignment;
    };
    std::vector<AlignedFrame> alignedFrames;
    std::string path; // fichier lu
    std::vector<Function> functions; // triées par adresse
    std::vector<Function> variables; // symboles publics qui ne sont pas des fonctions, taille inconnue
    std::vector<Line> lines;         // triées par adresse
    std::vector<std::string> files;
};

// Enregistrement CodeView du module PE chargé à 'base' (lu dans la mémoire du processus).
std::optional<CodeViewInfo> readCodeView(const Process& proc, uint64_t base);
// Lit un PDB ; nul si illisible ou si son identifiant ne correspond pas à 'expected' (quand fourni).
std::shared_ptr<const PdbData> loadPdb(const std::string& path, const CodeViewInfo* expected, std::string* error = nullptr);
// Chemins essayés pour le PDB d'un module, dans l'ordre.
std::vector<std::string> pdbCandidates(const Process& proc, const CodeViewInfo& cv, const std::string& modulePath);
// PDB du module chargé à 'base' (chemin du fichier du module : modulePath) ; mis en cache par identifiant.
std::shared_ptr<const PdbData> pdbForModule(const Process& proc, uint64_t base, const std::string& modulePath);
// Chemin Windows (C:\src\x.cpp) d'un fichier vu par le programme → chemin lisible ici : sous Wine, chemin
// Linux du préfixe ; sous Windows, inchangé. Vide si la conversion est impossible.
std::string hostPath(const Process& proc, const std::string& windowsPath);
// Dossiers de symboles de l'application (en plus de _NT_SYMBOL_PATH). Vide le cache des PDB absents.
void setPdbSearchPath(std::vector<std::string> dirs);
std::vector<std::string> pdbSearchPath();

} // namespace cm
