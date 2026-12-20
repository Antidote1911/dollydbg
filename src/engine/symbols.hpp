// DollyDbg - noms de fonctions des modules : symboles ELF (.symtab / .dynsym, lus dans le
// fichier), exports PE (lus en mémoire, donc aussi sous Wine/Proton), symboles COFF des exécutables
// MinGW (lus dans le fichier), emplacements GOT / IAT des fonctions importées, et décodage des noms Rust (v0 et ancien format) et C++.
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "delphi.hpp"

namespace cm {

class Process;
struct ModuleInfo;

struct SymbolHit {
    std::string name;      // nom complet décodé : <chenille_neon::game::Game>::update
    std::string shortName; // nom court : Game::update
    uint64_t start = 0;    // adresse du début de la fonction
    uint64_t offset = 0;   // décalage de l'adresse demandée dans la fonction
    uint64_t size = 0;     // taille du symbole si elle est connue
};

// Fonction nommée d'un module (symbole), pour les listes.
struct FunctionSymbol {
    uint64_t start = 0, size = 0; // taille 0 : inconnue (exports PE)
    std::string name, shortName;
};

// Fonction ou variable qu'un module prend ailleurs : 'slot' est la case (GOT, IAT) où le chargeur range son adresse.
struct ImportedSymbol {
    uint64_t slot = 0;
    uint64_t stub = 0;    // souche « fonction@plt » du module, 0 s'il n'y en a pas
    std::string name;     // nom complet décodé ; « #12 » pour un import par numéro
    std::string library;  // DLL nommée par le fichier (PE) ; vide pour un ELF, qui ne le dit pas
    bool delayed = false; // PE : répertoire des imports différés
    struct Binding {
        uint64_t address = 0; // valeur courante de la case
        bool pending = false; // mène encore à une souche locale
    };
    Binding binding(const Process& proc) const;
};

// Ce qu'un module met à la disposition des autres.
struct ExportedSymbol {
    uint64_t address = 0; // 0 : renvoi vers un autre module
    std::string name;     // « #12 » pour un export sans nom
    std::string forward;  // PE : « NTDLL.RtlAllocateHeap »
    uint32_t ordinal = 0; // PE
    bool data = false;    // variable
    bool resolver = false; // ELF : choisit au chargement la fonction qui servira (IFUNC) ; l'adresse n'est pas celle-ci
};

// Symboles ELF dont toute la plage est présente dans le fichier (hors .bss notamment).
struct FileSymbol {
    std::string name;
    uint64_t offset, size;
};
using ReadFileBytes = std::function<bool(uint64_t, void*, size_t)>;
std::vector<FileSymbol> elfFileSymbols(uint64_t fileSize, const ReadFileBytes& read);

struct ElfCodeRange {
    enum class Origin { Symbol, Entry, Unwind };
    std::string name;
    uint64_t address, offset, length;
    bool knownSize; // sinon, borne de lecture jusqu'au symbole suivant ou à la fin de la zone
    Origin origin = Origin::Symbol;
    uint32_t sectionIndex = 0;
};
struct ElfCodeIndex {
    enum class Architecture { Invalid, Unsupported, X86, X64 };
    Architecture architecture = Architecture::Invalid;
    bool sectionRelative = false; // ET_REL : les valeurs de symboles sont relatives à leur section
    std::vector<ElfCodeRange> functions;
    std::vector<std::string> sectionNames; // noms des sections exécutables des objets relogeables
};
ElfCodeIndex elfCodeIndex(uint64_t fileSize, const ReadFileBytes& read);

class SymbolTable {
public:
    explicit SymbolTable(const Process& proc);
    ~SymbolTable();

    // Fonction qui contient 'address' (chargement paresseux des symboles du module).
    std::optional<SymbolHit> lookup(uint64_t address);
    // Toutes les fonctions nommées du module qui contient 'address', triées par adresse.
    std::vector<FunctionSymbol> moduleFunctions(uint64_t address);
    // Fonctions décrites par .pdata (PE 64 bits) ou .eh_frame (ELF) dans le module qui contient 'address' : [début, fin),
    // triées. Un morceau chaîné à une fonction (UNW_FLAG_CHAININFO) la prolonge s'il la suit, sinon il est ignoré.
    std::vector<std::pair<uint64_t, uint64_t>> unwindFunctions(uint64_t address);
    // Nom de section ELF ou PE à cette adresse, vide si la table est absente.
    std::string sectionAt(uint64_t address);
    // Fonction importée dont l'adresse est rangée à 'slot' (entrée GOT ou IAT).
    std::optional<std::string> importAt(uint64_t slot);
    // Imports (par bibliothèque puis par nom) et exports (par nom) du module qui contient 'address'.
    std::vector<ImportedSymbol> moduleImports(uint64_t address);
    std::vector<ExportedSymbol> moduleExports(uint64_t address);
    // Adresse d'une fonction par son nom : étiquette, nom brut (_ZN…), nom décodé complet ou nom court
    // (Game::update, tally), puis sans tenir compte de la casse. Le programme principal est cherché
    // en premier, puis les bibliothèques.
    std::optional<uint64_t> addressOf(std::string_view name);
    // Variable globale (symbole de données) qui contient 'address' : nom court et décalage dans la variable.
    std::optional<SymbolHit> variableAt(uint64_t address);
    // Classes Delphi / C++Builder (RTTI) du module qui contient 'address', triées par VMT ; vide pour un
    // autre module.
    std::vector<DelphiClass> delphiClasses(uint64_t address);
    // Classe dont la VMT est à 'vmt' (la valeur du premier pointeur d'un objet Delphi).
    std::optional<DelphiClass> delphiClassAt(uint64_t vmt);
    struct DelphiObject {
        std::optional<uint64_t> pointer; // contenu de l'objet si ce n'est pas directement une VMT
        std::vector<DelphiClass> hierarchy; // de la classe exacte à la racine
    };
    DelphiObject delphiObjectAt(uint64_t address);
    // Oublie tout (processus changé, modules rechargés). Les étiquettes de l'utilisateur sont conservées.
    void clear();
    // Fonctions trouvées par l'analyse du module chargé à 'base' : [début, fin), triées par début. Elles bornent
    // les étiquettes et les symboles sans taille ; oubliées par clear().
    void setFunctionRanges(uint64_t base, std::vector<std::pair<uint64_t, uint64_t>> ranges);
    // Fonctions du module chargé à 'base' dont l'analyse a déduit le nom (bibliothèque reconnue, main, point d'entrée), triées par
    // début : elles nomment le code que ni un symbole ni une étiquette ne nomme. Oubliées par clear().
    void setDeducedFunctions(uint64_t base, std::vector<FunctionSymbol> functions);
    // Données que l'analyse a reconnues (tables des classes C++) : elles nomment ce qu'aucun symbole ne nomme. Oubliées par clear().
    void setDeducedVariables(uint64_t base, std::vector<FunctionSymbol> variables);
    // Étiquettes de l'utilisateur (adresse -> nom) : prioritaires sur les symboles du module, elles
    // nomment le code qui les suit jusqu'à la fin de leur fonction, au prochain symbole ou à la prochaine étiquette.
    void setUserLabels(std::map<uint64_t, std::string> labels);
    std::optional<std::string> userLabelAt(uint64_t address);

    struct Module;

private:
    Module* moduleFor(uint64_t address);
    const Process& proc_;
    std::mutex mtx_;
    std::map<std::string, std::unique_ptr<Module>> modules_; // clé : chemin + base
    std::map<uint64_t, std::string> labels_;
    std::map<uint64_t, std::vector<std::pair<uint64_t, uint64_t>>> functionRanges_; // base du module → fonctions
    std::map<uint64_t, std::vector<FunctionSymbol>> deduced_;                       // base du module → fonctions
    std::map<uint64_t, std::vector<FunctionSymbol>> deducedVariables_;              // base du module → données
};

// Nom lisible d'un symbole décoré (Rust v0 « _R… », Rust ancien « _ZN…17h…E », C++ Itanium, C++ MSVC « ?… »,
// C 32 bits « _f@8 »).
// Retourne le nom tel quel s'il n'est pas décoré ou pas reconnu.
std::string demangle(std::string_view name);
// Nom court pour l'affichage : sans paramètres génériques ni chemin de crate, deux derniers éléments.
std::string shortSymbolName(std::string_view demangled);

// Enregistre l'image ELF d'un module telle qu'elle est en mémoire (programme décompressé, code modifié) dans
// un fichier ELF lisible par un désassembleur : chaque segment PT_LOAD est replacé à son décalage de fichier,
// la table des sections (absente de la mémoire) est retirée de l'en-tête. Les octets sous les points d'arrêt
// sont ceux d'origine. Renvoie la taille écrite, 0 en cas d'échec.
uint64_t dumpElfImage(const Process& proc, const ModuleInfo& module, const std::string& path, std::string* error);

} // namespace cm
