// Classes C++ d'un module, d'après les informations de type que le compilateur laisse dans le programme (RTTI), même sans
// symboles : nom, classes de base, tables des méthodes virtuelles. Formats de GCC et Clang (ABI Itanium, MinGW compris) et de
// Visual C++. Rien pour un programme compilé sans RTTI (-fno-rtti, /GR-), ni pour une classe sans méthode virtuelle.
#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace cm {

class ModuleAnalysis;
class Process;
class SymbolTable;

struct CppClass {
    struct Base {
        std::string name;
        uint64_t typeInfo = 0;
        int64_t offset = 0; // place de l'objet de base dans l'objet ; -1 : base virtuelle, connue à l'exécution
        bool isVirtual = false;
    };
    struct Field {
        uint32_t offset = 0, size = 0;
        uint32_t methods = 0; // nombre de méthodes distinctes qui accèdent à cet emplacement
        uint64_t firstUse = 0;
        std::string name() const;
    };
    struct Constructor {
        uint64_t address;
        std::string name; // nom qualifié et signature, pour distinguer les surcharges
    };
    struct Table { // table des méthodes virtuelles
        uint64_t address = 0; // première méthode : la valeur du pointeur que porte l'objet
        int64_t offset = 0;   // place de ce pointeur dans l'objet
        std::vector<uint64_t> methods;  // 0 : destructeur d'une classe abstraite
        std::vector<std::string> names; // nom de chaque case, sans la classe : « draw », « ~Shape », « virt_0x18 »
    };
    std::string name;      // « game::Player »
    uint64_t typeInfo = 0; // type_info (Itanium) ou descripteur de type (Visual C++)
    std::vector<Base> bases;   // directes
    std::vector<Table> tables; // la principale d'abord ; vide si la table est dans un autre module
    std::vector<Constructor> constructors;
    std::vector<Field> fields; // indices tirés des accès à this, sans type supposé
    uint64_t size = 0;     // taille d'un objet, lue dans son destructeur ; 0 : inconnue
    bool microsoft = false; // classe de Visual C++ : un destructeur n'y occupe qu'une case
    bool abstract = false; // a des méthodes virtuelles pures
    bool library() const;  // classe de la bibliothèque C++ (std::…)
    std::string shortName() const; // sans les espaces de noms ni les paramètres du modèle
};

// Classes dont le module contient la description ou une table, triées par nom. 'data' : zones de données à parcourir.
std::vector<CppClass> readCppClasses(const Process& proc, uint64_t base, uint64_t end, bool is64, const std::vector<std::pair<uint64_t, uint64_t>>& data);

// Reconnaît les destructeurs, nomme les cases des tables et les méthodes qui n'ont pas de nom : « Player::virt_0x18 », ou
// « Player::what » quand la méthode redéfinie a un nom connu. Renvoie le nombre de fonctions nommées.
int nameCppMethods(const Process& proc, SymbolTable* symbols, ModuleAnalysis& analysis);

// Mots de la mémoire modifiable qui valent l'une des adresses données (triées) : objets d'une classe, par leur table de méthodes
// virtuelles. Un objet détruit peut y être encore. 'most' au plus ; s'arrête quand 'cancel' le demande.
std::vector<std::pair<uint64_t, uint64_t>> findPointers(const Process& proc, const std::vector<uint64_t>& values, bool is64, size_t most, const std::atomic<bool>& cancel);

} // namespace cm
