// DollyDbg - analyse statique d'un module : un parcours complet de son code construit des index
// interrogés ensuite instantanément par l'interface.
//
//   - fonctions : symboles du module, .pdata (PE 64 bits), point d'entrée et destinations d'appels sans symbole
//     (sub_XXXX), avec leur taille ;
//   - références croisées : appels, sauts, lectures / écritures / adresses [rip ± X], cas des tables de sauts ;
//   - accès aux champs : toutes les instructions [reg + décalage] (« qui touche le champ +0x190 ? ») ;
//   - tables de sauts (switch) : lea / movsxd (ou mov) / add / jmp registre, ou jmp [table + index*8], avec ou sans
//     table d'octets intermédiaire (Visual C++) ;
//   - chaînes : celles que le code désigne (avec la longueur passée juste après pour Rust) et les
//     chaînes terminées par un zéro des sections de données, ASCII / UTF-8 et UTF-16.
#pragma once

#include "cppclasses.hpp"
#include "disasm.hpp"
#include "process.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace cm {

class SymbolTable;
struct FunctionSymbol;

enum class RefKind : uint8_t {
    Call,    // call direct
    Jump,    // jmp direct
    Branch,  // saut conditionnel
    Read,    // lecture [rip ± X]
    Write,   // écriture [rip ± X]
    Address, // lea [rip ± X] (adresse prise)
    Case,    // cas d'une table de sauts (from = le jmp)
};
const char* refKindName(RefKind kind);

struct CodeRef {
    uint64_t from = 0, to = 0;
    RefKind kind = RefKind::Jump;
};

struct AnalyzedFunction {
    uint64_t start = 0, size = 0; // taille 0 : inconnue
    std::string name, shortName;  // vides pour une fonction trouvée par ses appels
    uint32_t callers = 0;         // nombre d'appels directs
    bool deduced = false;         // nom déduit du code, pas d'un symbole : bibliothèque reconnue, main, point d'entrée
    std::string library;          // d'où vient une fonction de bibliothèque reconnue (« Visual C++ 2010 », « egui 0.31.1 »)
    std::string learned;          // base de l'utilisateur d'où vient le nom (learnedfunctions.h)
    std::string source;           // fichier source et lignes, d'après un programme Rust : « app.rs:212-340 »
    bool named() const { return !name.empty(); }
    std::string displayName() const; // nom court, ou sub_<adresse>
    bool contains(uint64_t a) const { return a >= start && a < start + (size ? size : 1); }
};

struct JumpTable {
    uint64_t jump = 0;     // l'instruction « jmp » indirecte
    uint64_t table = 0;    // adresse de la table
    uint64_t base = 0;     // décalages ajoutés à cette adresse : la table, ou la base de l'image (Visual C++) ; 0 : adresses
    uint64_t indexTable = 0; // Visual C++ : table d'octets « cas → entrée » (0 : aucune) ; 'targets' en tient compte
    uint8_t entrySize = 4; // 4 : décalages signés relatifs à 'base' ; 8 (ou 4 en 32 bits) : adresses
    bool bounded = false;  // nombre de cas lu dans le « cmp index, N / ja » (ou « and index, N ») qui précède
    uint8_t indexReg = kNoReg; // registre de l'indice (famille : 0 rax, 1 rbx… 15 r15), intact au jmp ; kNoReg s'il est écrasé
    std::vector<uint64_t> targets;
};

struct DataTable;
// Modèle de l'éditeur hexa pour une table (« u32 K[8] @ 0; »), à appliquer avec la table pour base.
std::string dataTableTemplate(const DataTable& t, const std::string& name);

// Tableau de données indexé par le code : « movzx eax, byte ptr [rdx + rax] » après « lea rdx, [rip + T] »,
// « mov eax, [T + rcx*4] ». Bytecode d'une machine virtuelle, table de clés, S-box maison…
struct DataTable {
    uint64_t address = 0;
    uint8_t elementSize = 1;     // octets par élément (échelle de l'indice, ou taille de l'accès)
    uint32_t count = 0;          // éléments estimés : jusqu'à la donnée désignée suivante, 4 Kio au plus
    std::vector<uint64_t> users; // instructions qui l'indexent, triées
};

struct FieldUse {
    uint64_t at = 0;      // instruction
    int64_t disp = 0;     // décalage du champ
    uint8_t base = kNoReg; // registre de base (famille)
    uint8_t size = 0;     // taille de l'accès (0 : lea)
    bool write = false;
};

struct FoundString {
    uint64_t address = 0;
    std::string text; // UTF-8
    bool wide = false;  // UTF-16 dans la mémoire du processus
    uint32_t length = 0; // octets occupés dans le processus
};

// Constante d'un algorithme connu : valeur immédiate d'une instruction (base FNV-1a, polynôme CRC32, delta de
// TEA…) ou début d'une table dans les données (table CRC32, S-box AES, constantes SHA-256…).
struct KnownConstant {
    uint64_t address = 0; // l'instruction, ou le début de la table
    std::string name;     // « FNV-1a : base (32 bits) »
    bool data = false;    // table dans les données
};

// Nom de l'algorithme auquel appartient une valeur immédiate (nul : aucune). 'mnemonic' écarte les petites
// valeurs ambiguës (5381 de djb2 : seulement chargée par un mov).
const char* knownImmediate(uint64_t value, const std::string& mnemonic);

class ModuleAnalysis {
public:
    ModuleInfo module;
    size_t instructions = 0;
    std::vector<AnalyzedFunction> functions; // triées par adresse
    std::vector<CodeRef> refs;               // triées par destination puis origine
    std::vector<FieldUse> fields;            // triés par décalage puis adresse
    std::vector<JumpTable> jumpTables;       // triées par adresse du jmp
    std::vector<FoundString> strings;        // triées par adresse
    std::vector<KnownConstant> constants;    // triées par adresse
    std::vector<DataTable> dataTables;       // triées par adresse
    std::vector<CppClass> classes;           // classes C++ (RTTI), triées par nom
    std::unordered_map<uint64_t, size_t> methods; // méthode virtuelle → la classe qui l'introduit ou la redéfinit

    bool contains(uint64_t a) const { return a >= module.base && a < module.end(); }
    const AnalyzedFunction* functionAt(uint64_t address) const;
    // Plages [début, fin) des fonctions de taille connue, pour SymbolTable::setFunctionRanges.
    std::vector<std::pair<uint64_t, uint64_t>> functionRanges() const;
    // Fonctions dont le nom a été déduit, pour SymbolTable::setDeducedFunctions.
    std::vector<FunctionSymbol> deducedFunctions() const;
    std::vector<CodeRef> refsTo(uint64_t address) const;
    size_t refCount(uint64_t address) const;
    std::vector<FieldUse> fieldUses(int64_t disp) const;
    const JumpTable* jumpTableAt(uint64_t jump) const;
    // Cas d'une table de sauts qui mènent à 'target' : (jmp, numéros des cas).
    std::vector<std::pair<uint64_t, std::vector<int>>> casesAt(uint64_t target) const;
    const FoundString* stringAt(uint64_t address) const;
    const KnownConstant* constantAt(uint64_t address) const;
    // Table indexée par l'instruction 'user', s'il y en a une.
    const DataTable* dataTableUsedBy(uint64_t user) const;
    const DataTable* dataTableAt(uint64_t address) const; // table qui commence à 'address'
    // Table de méthodes virtuelles qui commence à 'address' (premier pointeur d'un objet), et sa classe.
    std::pair<const CppClass*, const CppClass::Table*> classTableAt(uint64_t address) const;
    const CppClass* classNamed(const std::string& name) const;
    // Classe d'une méthode virtuelle appelée avec l'objet lui-même (pas un relais), nulle sinon.
    const CppClass* classOfMethod(uint64_t start) const;
    // Tables et descriptions de type des classes, pour SymbolTable::setDeducedVariables.
    std::vector<FunctionSymbol> classVariables() const;

private:
    friend std::shared_ptr<ModuleAnalysis> analyzeModule(const Process&, SymbolTable*, const ModuleInfo&,
                                                         const SweepOptions&);
    std::multimap<uint64_t, std::pair<uint64_t, int>> cases_; // cible -> (jmp, numéro du cas)
};

// Analyse complète (quelques secondes pour quelques Mio de code). Thread quelconque ; renvoie nul
// si le parcours a été annulé.
std::shared_ptr<ModuleAnalysis> analyzeModule(const Process& proc, SymbolTable* symbols, const ModuleInfo& module,
                                              const SweepOptions& options = {});

// Nom d'une adresse, le même partout (CPU, graphe, registres, pile, describe() en Lua) : variable globale
// (+décalage), symbole ou étiquette (+décalage, sans dépasser sa fonction), souche PLT (strlen@plt), fonction
// trouvée par l'analyse (sub_…+décalage). Vide si rien ne la nomme : à l'appelant d'écrire module+décalage.
std::string symbolicName(SymbolTable* symbols, const ModuleAnalysis* analysis, uint64_t address);

// Graphe de flot d'une fonction : blocs de base (suites d'instructions sans saut entrant ni sortant au
// milieu) reliés par les sauts. Parcours récursif depuis l'entrée : le code mort et le remplissage
// entre fonctions sont ignorés.
enum class EdgeKind : uint8_t {
    Taken,       // saut conditionnel pris
    NotTaken,    // saut conditionnel non pris (instruction suivante)
    Jump,        // jmp direct
    Fallthrough, // bloc coupé par une étiquette : on continue
    Case,        // cas d'une table de sauts
};

struct BlockEdge {
    uint64_t to = 0;
    EdgeKind kind = EdgeKind::Jump;
};

struct BasicBlock {
    uint64_t start = 0, end = 0; // [start, end)
    std::vector<Instruction> instructions;
    std::vector<BlockEdge> successors;
    bool exits = false;    // se termine par ret, un appel terminal ou un saut hors de la fonction
};

struct FunctionGraph {
    uint64_t entry = 0;
    std::vector<BasicBlock> blocks; // triés par adresse, le premier est l'entrée
    bool truncated = false;         // trop d'instructions : graphe partiel
    const BasicBlock* blockAt(uint64_t address) const;
};

// Construit le graphe de la fonction qui commence en 'entry'. 'analysis' (facultatif) fournit la taille de
// la fonction et ses tables de sauts.
std::optional<FunctionGraph> buildFunctionGraph(const Process& proc, const ModuleAnalysis* analysis, uint64_t entry,
                                                std::string* error = nullptr, size_t maxInstructions = 20000);

// Texte d'une constante 32 / 64 bits vue comme un flottant, si elle en a l'air (0x40200000 → « 2.5 »).
std::optional<std::string> plausibleFloat(uint64_t bits, int size);

} // namespace cm
