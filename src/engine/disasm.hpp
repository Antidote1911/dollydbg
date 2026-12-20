// DollyDbg - désassembleur x86/x64 (Capstone, optionnel).
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cm {

class Process;

// Registres dans l'ordre de CpuRegisters : rax rbx rcx rdx rsi rdi rbp rsp r8…r15, puis rip.
constexpr uint8_t kNoReg = 0xFF, kRegRip = 16;

// Opérande mémoire d'une instruction (le premier s'il y en a plusieurs).
struct MemOperand {
    bool present = false;
    uint8_t base = kNoReg, index = kNoReg, scale = 1;
    int64_t disp = 0;
    uint8_t size = 0;     // taille de l'accès en octets (0 = inconnue)
    bool segment = false; // fs:/gs: (base lue dans les registres : CpuRegisters::fsBase / gsBase)
    bool gs = false;      // segment gs (sinon fs)
    bool write = false;   // l'instruction écrit à cette adresse (mov [x], …, add [x], …)
};

struct Instruction {
    uint64_t address = 0;
    std::vector<uint8_t> bytes;
    std::string mnemonic;
    std::string operands;
    uint8_t dispOffset = 0, dispSize = 0, immOffset = 0, immSize = 0;
    bool relativeBranch = false;
    bool isCall = false, isJump = false, isRet = false;
    std::optional<uint64_t> target; // destination d'un saut ou d'un appel direct
    bool conditional = false;       // saut conditionnel (jcc, jrcxz, loop)
    std::optional<int64_t> imm;     // valeur immédiate (hors cible de saut)
    uint8_t immOperandSize = 0;     // taille de l'opérande qui reçoit l'immédiat (octets)
    MemOperand mem;
    MemOperand mem2; // second opérande mémoire (source [rsi] de movs, [rdi] de cmps), rare
    std::string text() const { return operands.empty() ? mnemonic : mnemonic + " " + operands; }
    uint64_t end() const { return address + bytes.size(); }
    // Adresse visée par un opérande [rip ± X].
    std::optional<uint64_t> ripTarget() const
    {
        if (!mem.present || mem.base != kRegRip || mem.index != kNoReg) return std::nullopt;
        return end() + static_cast<uint64_t>(mem.disp);
    }
    // Donnée dont l'adresse ne dépend d'aucun registre général : [rip ± X], ou [X] dans du code 32 bits.
    std::optional<uint64_t> fixedAddress(bool is64) const
    {
        if (is64 || !mem.present || mem.segment || mem.base != kNoReg || mem.index != kNoReg) return ripTarget();
        return static_cast<uint32_t>(mem.disp);
    }
};

struct CpuRegisters;
// Famille d'un registre général (rax/eax/ax/al/ah → 0, ordre de CpuRegisters), 16 pour rip, -1 sinon.
int registerFamily(std::string_view name);
uint64_t registerValue(const CpuRegisters& regs, uint8_t family);
// Adresse visée par l'opérande mémoire, d'après les registres avant l'exécution de l'instruction (fs: / gs:
// comprises si la base du segment est connue).
std::optional<uint64_t> effectiveAddress(const Instruction& ins, const CpuRegisters& regs, bool is64);
// Même calcul pour un opérande donné de l'instruction ('m' : ins.mem ou ins.mem2).
std::optional<uint64_t> effectiveAddress(const Instruction& ins, const MemOperand& m, const CpuRegisters& regs, bool is64);
// Saut conditionnel (jcc, jrcxz, loop…) : vrai s'il sera pris d'après les registres avant son exécution,
// vide pour une autre instruction.
std::optional<bool> branchTaken(const Instruction& ins, const CpuRegisters& regs, bool is64);
// Valeur immédiate faite d'au moins 4 caractères imprimables (morceau de texte comparé ou copié par blocs,
// « movabs rdx, 0x617365536e65704f » → « OpenSesa »), dans l'ordre de la mémoire ; vide sinon.
std::optional<std::string> immediateAscii(const Instruction& ins);

// Registres lus et écrits par une instruction, opérandes implicites compris (Capstone). Bits 0-15 : familles
// rax…r15 ; bit 16 : drapeaux ; bits 32-47 : xmm0…xmm15 (ou ymm / zmm).
struct RegAccess {
    uint64_t read = 0, written = 0;
    uint64_t partial = 0;    // parmi 'written' : registres écrits en partie seulement (al, ax…)
    uint64_t addressing = 0; // parmi 'read' : registres qui ne servent qu'au calcul d'une adresse mémoire
    bool memRead = false, memWritten = false; // opérande mémoire explicite
    bool pointerMove = false; // mov vers un registre entier de la largeur d’une adresse
    bool clears = false;     // xor r, r / sub r, r / pxor x, x : le résultat ne dépend pas de l'opérande
};
constexpr uint64_t kAccessFlags = 1ull << 16;
RegAccess registerAccess(const uint8_t* data, size_t len, uint64_t address, bool is64);

bool disassemblerAvailable();
std::vector<Instruction> disassemble(const uint8_t* data, size_t len, uint64_t address, bool is64, size_t maxCount);

// Décodage rapide d'une seule instruction, sans construire de texte (balayage ROP, décodage arrière en
// masse) : seulement la longueur et la nature. length == 0 : octet indécodable.
struct FastInsn {
    uint8_t length = 0;
    bool ret = false;         // ret / retf (fin possible d'un gadget)
    bool syscall = false;     // syscall / sysenter
    bool controlFlow = false; // saut, appel, ret, int, iret, syscall… (interdit au milieu d'un gadget)
};
FastInsn decodeFast(const uint8_t* data, size_t len, bool is64);
std::vector<Instruction> disassemble(const Process& proc, uint64_t address, size_t maxCount);
std::optional<Instruction> disassembleOne(const Process& proc, uint64_t address);
// Retrouve l'instruction qui se termine juste avant 'address' (heuristique de décodage arrière).
std::optional<Instruction> previousInstruction(const Process& proc, uint64_t address);
// Signature AOB unique pour l'instruction (décalages/adresses relatives remplacés par ??). 'original' : octets
// d'origine à 'address', à la place de ceux d'un patch en mémoire.
std::optional<std::string> makeSignature(const Process& proc, uint64_t address, std::string* moduleName,
                                         std::string* error, const std::vector<uint8_t>* original = nullptr);

// Modèle de script d'injection de code à 'address' : les instructions recouvertes par un « jmp »
// de 5 octets sont recopiées dans une zone allouée (sauts et accès rip relogés en adresses
// "module"+décalage), suivies d'un retour. L'utilisateur ajoute son code sous « newmem: ».
// 'captureRegister' (ex. « r13 ») : le code injecté range ce registre dans un pointeur nommé
// 'pointerSymbol' (p_<décalage> par défaut), déclaré pour la table : les valeurs s'écrivent alors
// [p_13B67A]+18C. C'est la façon stable de retrouver une structure du jeu dont l'adresse change.
std::optional<std::string> injectionScript(const Process& proc, uint64_t address, std::string* error,
                                           const std::string& captureRegister = {}, std::string* pointerSymbol = nullptr);

// Patchs d'un saut conditionnel (jcc rel8 / rel32) : inverser la condition, toujours sauter, ne jamais sauter.
enum class JumpPatch { Invert, Always, Never, Redirect };
// Redirect : même condition, nouvelle destination `to` (saut conditionnel ou jmp relatif).
std::optional<std::vector<uint8_t>> jumpPatchBytes(const Instruction& ins, JumpPatch kind, std::string* error, uint64_t to = 0);
// Script de table qui remplace les octets de l'instruction à 'address' par 'bytes' (même taille ou
// moins), retrouvée par une signature unique, et remet les octets d'origine à la désactivation.
// 'original' : octets d'origine à 'address' quand la mémoire porte déjà un patch ; la signature et la désactivation
// portent sur eux, comme dans un programme qui vient d'être lancé.
std::optional<std::string> replaceScript(const Process& proc, uint64_t address, const std::vector<uint8_t>& bytes,
                                         const std::string& comment, std::string* error,
                                         const std::vector<uint8_t>* original = nullptr);
// Nom 64 bits d'un registre général (r13d → r13, eax → rax), vide s'il n'en est pas un.
std::string register64Name(std::string_view name);

// Parcours linéaire du code exécutable d'un module (ou de toute la mémoire exécutable si 'module'
// est vide). 'visit' reçoit chaque instruction décodée ; renvoyer false arrête le parcours.
// 'progress' (0 à 1) peut être nul ; le parcours s'arrête si *cancel devient vrai.
struct SweepOptions {
    const std::atomic<bool>* cancel = nullptr;
    void (*progress)(double, void*) = nullptr;
    void* progressData = nullptr;
    // Données au milieu du code (tables de sauts de Visual C++) : début -> fin. Sautées ; 'visit' peut en ajouter en
    // chemin, devant lui.
    const std::map<uint64_t, uint64_t>* data = nullptr;
};
void sweepCode(const Process& proc, const std::string& module, const SweepOptions& options,
               const std::function<bool(const Instruction&)>& visit);

} // namespace cm
