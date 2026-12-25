// Report de changements entre fichiers, partie sans interface : changements qui mènent d'un original A à sa
// version modifiée B, endroits d'un troisième fichier C où les reporter (les adresses peuvent différer : chaque
// endroit est noté d'après les octets voisins), recherche par similitude et blocs communs à plusieurs fichiers.
#pragma once

#include "hexcore.hpp"

#include <atomic>
#include <cstdint>
#include <optional>
#include <vector>

namespace hex::report {

constexpr size_t kMaxChanges = 100000;  // changements gardés entre A et B
constexpr size_t kMaxCandidates = 12;   // emplacements proposés par changement

struct Span {
    size_t begin = 0, end = 0; // [begin, end) ; vide pour une insertion ou une suppression
    size_t size() const { return end - begin; }
    bool empty() const { return begin == end; }
    bool operator==(const Span&) const = default;
};

// Une suite d'octets de A remplacée par une suite de B.
struct Change {
    Span before, after;
    bool operator==(const Change&) const = default;
};

// Changements de A vers B. À taille égale, chaque suite d'octets différents ; sinon la comparaison reprend à la
// première suite commune trouvée dans les 4096 octets suivants. 'truncated' : la limite kMaxChanges est atteinte.
std::vector<Change> changes(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b, bool* truncated = nullptr);

enum class State {
    Original, // C contient les octets de A : le changement peut être reporté
    Applied,  // C contient déjà ceux de B
    Conflict, // ni l'un ni l'autre
};

struct Candidate {
    size_t pos = 0, len = 0;          // plage de C à remplacer
    size_t matching = 0, context = 0; // voisins identiques / voisins examinés
    int score = 0;                    // 0..100 : 80 points pour les voisins, 20 pour les octets de A ou de B
    State state = State::Conflict;
    // Indices trop minces pour appliquer sans vérifier.
    bool weak() const { return context < 6 || score < 85 || state == State::Conflict; }
    bool operator==(const Candidate&) const = default;
};

// Deux premiers emplacements trop proches pour choisir (cinq points d'écart ou moins).
bool ambiguous(const std::vector<Candidate>& candidates);

// Un changement et ses voisins stables (identiques dans A et B) sur 'radius' octets de chaque côté.
class Locator {
public:
    Locator(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b, const Change& change, size_t radius);
    // Meilleurs emplacements dans C, du plus sûr au moins sûr ; à score égal, le plus proche de l'adresse de A.
    std::vector<Candidate> locate(const std::vector<uint8_t>& c, const std::atomic<bool>& stop) const;
    // Note de l'emplacement 'pos' ; 'manual' : choisi par l'utilisateur, gardé même sans indice.
    std::optional<Candidate> at(const std::vector<uint8_t>& c, size_t pos, bool manual) const;

private:
    struct Neighbour {
        size_t distance;
        uint8_t value;
    };
    struct Seed {
        int64_t relative; // position du motif par rapport au début de la plage
        std::vector<uint8_t> word;
    };
    std::optional<Candidate> evaluate(const std::vector<uint8_t>& c, size_t pos, size_t len, bool manual) const;
    void consider(const std::vector<uint8_t>& c, size_t pos, std::vector<Candidate>& best) const;
    std::vector<Candidate> exhaustive(const std::vector<uint8_t>& c, const std::atomic<bool>& stop) const;
    std::vector<Seed> seeds() const;
    const uint8_t *old_, *new_;
    size_t oldLen_, newLen_, origin_;
    std::vector<Neighbour> left_, right_; // à la distance d : l'octet début-1-d, ou fin+d
};

// ====================================================================== recherche par similitude

struct SimilarHit {
    uint64_t offset = 0;
    size_t matching = 0; // octets identiques parmi les octets imposés du motif
};
struct SimilarResult {
    std::vector<SimilarHit> hits; // les meilleurs, par score décroissant puis par adresse
    uint64_t total = 0;           // nombre de positions au-dessus du seuil
    size_t compared = 0;          // octets imposés du motif (les jokers ne comptent pas)
};
// Positions de [begin, end) où au moins 'percent' % des octets imposés du motif sont présents. Les positions
// peuvent se chevaucher. Arrêtée par 'cancel', la recherche ne rend rien.
SimilarResult findSimilar(const ByteSource& src, const Pattern& p, uint64_t begin, uint64_t end, int percent,
                          size_t limit = 4096, const std::function<bool()>& cancel = {});

struct Block {
    uint64_t offset = 0, length = 0;
};
// Suites d'au moins 'minimum' octets identiques à la même adresse dans toutes les sources (deux au moins).
// 'total' : nombre de blocs trouvés, la liste étant limitée à 'limit'.
std::vector<Block> commonBlocks(const std::vector<const ByteSource*>& sources, uint64_t minimum, size_t limit = 4096,
                                uint64_t* total = nullptr, const std::function<bool()>& cancel = {});

} // namespace hex::report
