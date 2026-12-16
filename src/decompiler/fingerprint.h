// Empreintes de fonctions compatibles avec « Function ID » de Ghidra : deux nombres qui ne dépendent ni de l'adresse de
// chargement ni des adresses désignées, donc communs à toutes les copies d'une fonction de bibliothèque. Portage de
// MessageDigestFidHasher et des masques de SleighDebugLogger, sur les mêmes tables d'instructions. Processus du moteur
// seulement (decompilerprocess.h).
#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>

// Une instruction, réduite à ce qui entre dans les empreintes.
struct InstructionPrint {
    uint8_t length = 0;
    uint8_t operands = 0;
    uint8_t constants = 0;               // valeurs retenues par l'empreinte précise
    std::array<uint8_t, 16> code{};      // octets de l'instruction, sans les bits des opérandes
    std::array<uint32_t, 8> full{}, specific{}; // un nombre par opérande
};

struct FunctionPrint {
    uint16_t units = 0;    // instructions, sans les appels ni le remplissage ; 0 : fonction trop courte pour être reconnue
    uint8_t constants = 0; // valeurs retenues par l'empreinte précise
    uint64_t full = 0;     // sans les valeurs des constantes
    uint64_t specific = 0; // avec les petites constantes
};

class Fingerprinter {
public:
    explicit Fingerprinter(int bits); // lève une LowlevelError si les tables manquent
    ~Fingerprinter();
    // 'isAddress' : la valeur lue à [from, to[ est une adresse du programme, qui change d'une copie à l'autre.
    using IsAddress = std::function<bool(uint64_t from, uint64_t to, int64_t value)>;
    bool instruction(uint64_t at, std::span<const uint8_t, 16> bytes, const IsAddress& isAddress, InstructionPrint& out);

private:
    struct Private;
    std::unique_ptr<Private> d;
};

// Empreinte d'une fonction, instruction par instruction dans l'ordre des adresses.
class FunctionHasher {
public:
    void add(const InstructionPrint& i, std::span<const uint8_t> bytes, bool call);
    FunctionPrint result() const;

private:
    static constexpr int kLongest = 32766;
    uint64_t full_ = 0xcbf29ce484222325, specific_ = 0xcbf29ce484222325;
    int units_ = 0, calls_ = 0, constants_ = 0, seen_ = 0;
};
