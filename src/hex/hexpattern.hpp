// Modèles de données (« binary templates » de 010 Editor, « patterns » d'ImHex) : un petit langage proche
// du C qui décrit la structure des octets ; son exécution sur une source produit un arbre de champs
// (nom, type, décalage, taille, valeur, couleur) que l'éditeur hexa colore.
//
//   #pragma endian little            // ou big
//   enum Kind : u8 { Text = 1, Image, Sound = 5 };
//   bitfield Flags { visible : 1; locked : 1; level : 6; };
//   struct Entry {
//       u32 offset;
//       u16 size;
//       Kind kind;
//       Flags flags;
//       char name[16];
//       if (kind == Kind::Image) { u16 width; u16 height; }
//       u8 data[size] @ offset;      // placé ailleurs, ne fait pas avancer le curseur
//   };
//   struct Header { char magic[4]; be u32 count; Entry entries[count]; };
//   Header header @ 0x00;
//
// Également : union, typedef (010), using (ImHex), while (...) { … }, padding[n], $ (curseur), $ = expr;,
// sizeof(), addressof(), parent, size() / FileSize(), eof() / FEof(), read_u8..read_u64(pos),
// attributs [[color("FF8800"), name("…"), comment("…"), hidden]], tableaux de char terminés par zéro (char s[];).
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace hex {
class ByteSource;
}

namespace hex::tpl {

struct Node {
    enum class Kind { Unsigned, Signed, Float, Bool, Char, String, Enum, Struct, Union, Array, Bitfield, BitMember, Padding };
    Kind kind = Kind::Unsigned;
    std::string name, type, value, comment;
    uint64_t offset = 0, size = 0; // relatifs à la source (absolus)
    uint32_t color = 0;            // 0xRRGGBB, 0 : aucune
    bool hidden = false;
    bool computed = false;         // champ issu d'une expression, sans octets dans la source
    bool bigEndian = false;
    int line = 0;
    // Valeur numérique (scalaires, énumérations, champs de bits).
    uint64_t u = 0;
    int64_t i = 0;
    double f = 0;
    // Tableau de scalaires : taille d'un élément (éléments non créés au-delà de kMaxArrayChildren).
    uint64_t count = 0;
    int elementSize = 0;
    // Énumération : noms et valeurs (saisie par nom).
    std::shared_ptr<const std::vector<std::pair<std::string, int64_t>>> enumValues;
    Node* parent = nullptr;
    std::vector<std::unique_ptr<Node>> children;
    bool scalar() const { return kind != Kind::Struct && kind != Kind::Union && kind != Kind::Array && kind != Kind::Bitfield; }
};

constexpr uint64_t kMaxArrayChildren = 4096;

struct Result {
    std::vector<std::unique_ptr<Node>> roots;
    std::string error; // vide : succès (les champs créés avant une erreur restent)
    int errorLine = 0;
    size_t nodes = 0;
};

// Exécute 'source' sur 'src' ; le curseur de départ et les placements @ sont relatifs à 'base'.
Result run(const std::string& source, const ByteSource& src, uint64_t base);

// Feuilles colorées (champs scalaires, chaînes, tableaux de scalaires), triées par décalage.
struct Span {
    uint64_t offset = 0, size = 0;
    uint32_t color = 0;
    const Node* node = nullptr;
};
std::vector<Span> spans(const Result& r);

// Nouvelle valeur d'un champ scalaire saisie dans l'arbre (entier, flottant, booléen, caractère, énumération
// par nom ou valeur) ; nullopt et 'error' si elle ne convient pas.
bool encodeField(const Node& n, const std::string& text, std::vector<uint8_t>& out, std::string* error);

} // namespace hex::tpl
