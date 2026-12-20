// DollyDbg - lignes de code source des modules qui ont des informations de débogage :
//   ELF : DWARF .debug_line, dans le fichier ou dans un fichier séparé trouvé par son identifiant de build
//         (/usr/lib/debug/.build-id/xx/yyyy.debug). Linux, avec libdw (elfutils).
//   PE  : fichier PDB (voir pdb.hpp), sous Windows et pour les programmes lancés sous Wine.
//         Sous Linux, DWARF de MinGW embarqué ou séparé (.gnu_debuglink).
#pragma once

#include "debugtypes.hpp"
#include "process.hpp"

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace cm {

struct SourceLine {
    std::string file; // chemin tel qu'enregistré par le compilateur
    uint32_t line = 0;
    uint64_t address = 0; // début de la ligne (adresse dans le processus)
    bool statementStart = false; // première instruction de la ligne (is_stmt)
};

// Variable locale ou argument visible à une adresse (DWARF, PDB), sans sa valeur : son emplacement est relatif au cadre.
struct SourceVariable {
    enum class Kind : uint8_t { Signed, Unsigned, Float, Bool, Pointer, CharPointer, Other };
    // RegisterMemory : en mémoire à registre + offset ; RegisterValue : la valeur vaut registre + offset (variable
    // calculée par l'optimiseur) ; Constant : la valeur vaut 'address' (constante connue du compilateur).
    // Computed : valeur calculée par 'expr' (petit calcul sur des registres et constantes, voir evaluateExpr).
    // EntryValue : la valeur qu'avait le registre 'reg' à l'entrée de la fonction (DW_OP_entry_value), retrouvée au
    // site d'appel de l'appelant (callSiteValue).
    enum class Where : uint8_t { FrameBase, Register, Static, Unknown, RegisterMemory, RegisterValue, Constant, Computed, EntryValue, Pieces };
    std::string name, type; // type écrit comme en C (« const char* », « int[3] »)
    bool parameter = false;
    Kind kind = Kind::Other;
    uint32_t size = 0;      // taille d'une valeur (d'un élément pour un tableau)
    uint32_t count = 0;     // tableau : nombre d'éléments ; 0 sinon
    Where where = Where::Unknown;
    int64_t offset = 0;     // FrameBase : décalage depuis la base du cadre
    int reg = -1;           // Register : numéro DWARF (0 rax, 1 rdx, 2 rcx, 3 rbx, 4 rsi, 5 rdi, 6 rbp, 7 rsp, 8-15 r8-r15)
    uint64_t address = 0;   // Static : adresse dans le processus
    // Structure ou union : ses membres (un niveau ; un membre structure a le genre Other et ses propres membres
    // non relevés).
    using Enumerators = std::vector<std::pair<uint64_t, std::string>>;
    Enumerators enumerators{}; // valeurs du type exact de cette variable, y compris derrière un typedef
    struct Field {
        std::string name, type;
        uint32_t offset = 0;
        Kind kind = Kind::Other;
        uint32_t size = 0, count = 0;
        BitField bits{};
        Enumerators enumerators{};
    };
    std::vector<Field> fields;
    struct Piece {
        uint32_t at, size; // octets dans la variable
        int reg;           // numéro DWARF normalisé, 17 à 32 pour XMM
        std::optional<int32_t> displacement{}; // si présent, lire en mémoire à registre + déplacement
    };
    std::vector<Piece> pieces;
    std::vector<std::pair<uint8_t, uint64_t>> expr; // Computed : opérations DWARF (code, opérande)
};

// Calcul DWARF d'une valeur (Where::Computed) avec les registres donnés (numéros DWARF) ; nullopt si une
// opération n'est pas comprise ou qu'un registre manque.
std::optional<uint64_t> evaluateExpr(const std::vector<std::pair<uint8_t, uint64_t>>& expr,
                                     const std::function<std::optional<uint64_t>(int)>& reg);

struct FrameVariables {
    std::string function;
    uint64_t functionStart = 0; // dans le processus
    // Base du cadre : CFA (adresse de la pile avant l'appel) si frameBaseReg vaut -1, sinon registre + décalage.
    int frameBaseReg = -1;
    int64_t frameBaseOffset = 0;
    uint32_t frameBaseAlignment = 1; // aligner la base vers le bas après l’addition (VFRAME x86)
    std::vector<SourceVariable> variables; // arguments d'abord, puis variables du bloc le plus intérieur vers l'extérieur
};

class SourceLines {
public:
    explicit SourceLines(const Process& proc);
    ~SourceLines();

    // Vrai si les informations de débogage des programmes du système sont lues : DWARF sous Linux (selon la
    // compilation), PDB sous Windows. Les PDB sont toujours lus.
    static bool available();
    // Adresse virtuelle de l’objet ELF pour un octet du segment exécutable.
    static std::optional<uint64_t> elfCodeAddress(const std::string& path, uint64_t fileOffset);
    // Ligne qui contient 'address' (chargement paresseux du module).
    std::optional<SourceLine> lineAt(uint64_t address);
    // Texte de la ligne dans le fichier source, s'il est lisible sur cette machine.
    std::optional<std::string> sourceText(const SourceLine& line);
    // Ligne qui contient 'address' et étendue de son code, pour le pas à pas par ligne.
    std::optional<LineSpan> spanAt(uint64_t address);
    // Fichiers source cités par les lignes du module qui contient 'address', triés.
    std::vector<std::string> sourceFiles(uint64_t address);
    // Contenu d'un fichier source, vide s'il n'est pas lisible sur cette machine.
    std::vector<std::string> fileText(const std::string& file);
    // Code de chaque ligne de 'file' dans le module de 'address' : adresses où la ligne commence, croissantes. Une ligne a
    // plusieurs endroits quand le compilateur l'a découpée (boucle) ou recopiée (fonction intégrée à ses appelants).
    std::map<uint32_t, std::vector<uint64_t>> lineAddresses(uint64_t address, const std::string& file);
    // Sources déplacées depuis la compilation : un chemin qui commence par 'first' est lu sous 'second'.
    void setSourceFolders(std::vector<std::pair<std::string, std::string>> folders);
    // Arguments et variables locales visibles à 'address' (DWARF d'un ELF, PDB d'un PE).
    std::optional<FrameVariables> variablesAt(uint64_t address);
    // Disposition d'une structure, classe ou union nommée 'name' dans le DWARF ou le PDB du module qui contient 'address' :
    // type (nom C), size et fields (un niveau). Première définition complète trouvée.
    std::optional<SourceVariable> typeLayout(uint64_t address, const std::string& name);
    // Registres de l'appelant (numéros DWARF 0-15, 16 = adresse de retour) d'après le CFI (.eh_frame) du module
    // qui contient 'pc', à partir des registres 'reg' valables à 'pc' : rsp = CFA, registres sauvegardés lus dans
    // la pile, registres préservés inchangés (PE 64 bits : tables .pdata / .xdata) ; nullopt pour un registre perdu (rax, rdi… après un appel).
    using RegisterSet = std::array<std::optional<uint64_t>, 17>;
    // Valeur passée dans le registre 'reg' par l'appel dont l'adresse de retour est 'returnAddress' (DWARF de
    // l'appelant : DW_TAG_call_site_parameter, DW_AT_call_value) : calcul à évaluer avec les registres de l'appelant.
    std::optional<std::vector<std::pair<uint8_t, uint64_t>>> callSiteValue(uint64_t returnAddress, int reg);
    std::optional<RegisterSet> callerRegisters(uint64_t pc, const std::function<std::optional<uint64_t>(int)>& reg);
    // Pour le décompilateur : signature et variables d'une fonction (son début), globale qui contient une adresse, type
    // nommé. La première question lit tout l'index du module : prepareTypes() le fait à l'avance, hors de l'interface.
    void prepareTypes(uint64_t address);
    std::optional<DebugFunction> functionInfo(uint64_t start);
    std::optional<DebugVariable> globalInfo(uint64_t address);
    std::optional<DebugType> typeInfo(uint64_t address, const std::string& name);
    void clear();

    struct ModuleLines;

private:
    ModuleLines* moduleFor(uint64_t address);
    const std::vector<std::string>& readSource(const std::string& file);
    const Process& proc_;
    std::mutex mtx_;
    std::map<std::string, std::unique_ptr<ModuleLines>> modules_; // clé : chemin + base
    std::map<std::string, std::vector<std::string>> files_;      // fichiers source lus
    std::vector<std::pair<std::string, std::string>> folders_;
};

} // namespace cm
