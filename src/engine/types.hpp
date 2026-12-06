// CheatMagic - types de valeurs, encodage/décodage, motifs d'octets.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cm {

enum class ValueType : uint8_t {
    Byte,
    Int16,
    Int32,
    Int64,
    Float,
    Double,
    String,    // UTF-8 / ASCII
    String16,  // UTF-16LE
    ByteArray, // tableau d'octets (AOB), jokers autorisés pour la recherche
};

constexpr bool isNumeric(ValueType t) { return t <= ValueType::Double; }
constexpr bool isFloating(ValueType t) { return t == ValueType::Float || t == ValueType::Double; }

constexpr bool isInteger(ValueType t) { return t <= ValueType::Int64; }

// Lecture des entiers : signée ou non. Par défaut l'octet est non signé (0..255) et les autres
// tailles signées.
enum class Sign : uint8_t { Default, Signed, Unsigned };
constexpr bool isSignedType(ValueType t, Sign s)
{
    return s == Sign::Default ? t != ValueType::Byte : s == Sign::Signed;
}
// Forme canonique : Default quand le choix correspond au comportement par défaut du type.
constexpr Sign makeSign(ValueType t, bool isSigned)
{
    return isSigned == isSignedType(t, Sign::Default) ? Sign::Default : (isSigned ? Sign::Signed : Sign::Unsigned);
}

// Taille fixe du type, 0 pour les types à longueur variable.
size_t fixedSize(ValueType t);
// Vrai si v tient dans le type entier, lu comme signé ou non signé (ex. octet : -128..255).
bool intFitsType(ValueType t, int64_t v);
// Vrai si v est dans l'intervalle exact du type, signé ou non signé (toujours vrai sur 8 octets).
bool intInRange(ValueType t, int64_t v, bool isSigned);
// Identifiant stable (sérialisation) : "int32", "float"...
const char* valueTypeId(ValueType t);
// Libellé affiché à l'utilisateur.
const char* valueTypeLabel(ValueType t);
std::optional<ValueType> valueTypeFromId(std::string_view id);
const std::vector<ValueType>& allValueTypes();

// Motif d'octets avec masque (0xFF = octet comparé, 0x00 = joker, 0xF0/0x0F = demi-joker).
struct Pattern {
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> mask;
    size_t size() const { return bytes.size(); }
};

// Convertit un texte saisi en octets à écrire en mémoire.
std::optional<std::vector<uint8_t>> encodeValue(ValueType t, std::string_view text, bool hex = false);
// Formate des octets lus en mémoire.
std::string formatValue(ValueType t, const uint8_t* data, size_t len, bool hex = false, Sign sign = Sign::Default);
// "48 8B ?? 05 *? ..." ou "488B??05"
std::optional<Pattern> parsePattern(std::string_view text);
std::string toHex(const uint8_t* data, size_t len, bool spaced = true);
std::string hexAddress(uint64_t v);

// Utilitaires texte indépendants de la locale.
std::string trim(std::string_view s);
std::string toLower(std::string_view s);
bool iequals(std::string_view a, std::string_view b);
std::optional<int64_t> parseInt(std::string_view s, bool hex);
std::optional<double> parseDouble(std::string_view s);
std::string formatDouble(double v);
std::string formatFloat(float v);

std::u16string utf8ToUtf16(std::string_view s);
std::string utf16ToUtf8(const char16_t* s, size_t len);

} // namespace cm
