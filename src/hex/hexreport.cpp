#include "hexreport.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <queue>
#include <tuple>
#include <unordered_map>

namespace hex::report {

namespace {

// Tailles différentes : première suite d'octets commune aux deux restes, cherchée dans une fenêtre bornée pour
// que le travail reste limité quand les fichiers n'ont plus rien en commun.
std::optional<std::pair<size_t, size_t>> resync(const uint8_t* a, size_t na, const uint8_t* b, size_t nb)
{
    constexpr size_t kWindow = 4096;
    const size_t shortest = std::min(na, nb);
    const size_t width = shortest < 16 ? 4 : 8;
    if (shortest < width) return std::nullopt;
    auto key = [width](const uint8_t* p) {
        uint64_t k = 0;
        std::memcpy(&k, p, width);
        return k;
    };
    std::unordered_map<uint64_t, size_t> left, right;
    const size_t last = std::min(kWindow, std::max(na, nb) - width);
    for (size_t i = 0; i <= last; ++i) {
        if (i + width <= na) {
            const uint64_t k = key(a + i);
            if (auto it = right.find(k); it != right.end()) return std::pair{i, it->second};
            left.try_emplace(k, i);
        }
        if (i + width <= nb) {
            const uint64_t k = key(b + i);
            if (auto it = left.find(k); it != left.end()) return std::pair{it->second, i};
            right.try_emplace(k, i);
        }
    }
    return std::nullopt;
}

// Première occurrence de 'word' dans [from, n), ou n.
size_t findBytes(const uint8_t* data, size_t n, const std::vector<uint8_t>& word, size_t from)
{
    const size_t m = word.size();
    if (m == 0 || n < m) return n;
    for (size_t i = from; i + m <= n;) {
        const void* hit = std::memchr(data + i, word[0], n - m - i + 1);
        if (!hit) return n;
        i = static_cast<size_t>(static_cast<const uint8_t*>(hit) - data);
        if (!std::memcmp(data + i, word.data(), m)) return i;
        ++i;
    }
    return n;
}

} // namespace

std::vector<Change> changes(const std::vector<uint8_t>& fullA, const std::vector<uint8_t>& fullB, bool* truncated)
{
    if (truncated) *truncated = false;
    std::vector<Change> result;
    size_t suffix = 0;
    while (suffix < fullA.size() && suffix < fullB.size() && fullA[fullA.size() - 1 - suffix] == fullB[fullB.size() - 1 - suffix]) ++suffix;
    const uint8_t *a = fullA.data(), *b = fullB.data();
    const size_t na = fullA.size() - suffix, nb = fullB.size() - suffix;
    size_t i = 0, j = 0;
    while (i < na || j < nb) {
        if (i < na && j < nb && a[i] == b[j]) {
            ++i;
            ++j;
            continue;
        }
        if (result.size() == kMaxChanges) {
            if (truncated) *truncated = true;
            return result;
        }
        const size_t si = i, sj = j;
        if (na - i == nb - j) {
            while (i < na && a[i] != b[j]) {
                ++i;
                ++j;
            }
        } else if (auto next = resync(a + i, na - i, b + j, nb - j)) {
            i += next->first;
            j += next->second;
        } else {
            i = na;
            j = nb;
        }
        result.push_back({{si, i}, {sj, j}});
    }
    return result;
}

bool ambiguous(const std::vector<Candidate>& candidates)
{
    return candidates.size() > 1 && candidates[0].score - candidates[1].score <= 5;
}

Locator::Locator(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b, const Change& change, size_t radius)
    : old_(a.data() + change.before.begin), new_(b.data() + change.after.begin), oldLen_(change.before.size()),
      newLen_(change.after.size()), origin_(change.before.begin)
{
    // Les voisins qui changent eux-mêmes entre A et B ne prouvent rien : ils sont laissés de côté.
    for (size_t d = 0; d < radius; ++d) {
        if (d < change.before.begin && d < change.after.begin) {
            const uint8_t v = a[change.before.begin - 1 - d];
            if (v == b[change.after.begin - 1 - d]) left_.push_back({d, v});
        }
        if (change.before.end + d < a.size() && change.after.end + d < b.size()) {
            const uint8_t v = a[change.before.end + d];
            if (v == b[change.after.end + d]) right_.push_back({d, v});
        }
    }
}

std::optional<Candidate> Locator::evaluate(const std::vector<uint8_t>& c, size_t pos, size_t len, bool manual) const
{
    if (pos > c.size() || len > c.size() - pos) return std::nullopt;
    const uint8_t* window = c.data() + pos;
    const size_t context = left_.size() + right_.size();
    const size_t end = pos + len;
    size_t matching = 0;
    for (const auto& n : left_) matching += pos > n.distance && c[pos - 1 - n.distance] == n.value;
    for (const auto& n : right_) matching += end + n.distance < c.size() && c[end + n.distance] == n.value;
    // Un octet courant sans aucun indice autour ne situe rien.
    if (!manual && context > 0 && matching * 3 < context && len < 4 && matching + len < 6) return std::nullopt;
    State state = State::Conflict;
    // Plage vide : rien à comparer (et memcmp n'accepte pas le pointeur nul d'un fichier vide).
    auto same = [&](const uint8_t* bytes) { return len == 0 || !std::memcmp(window, bytes, len); };
    if (len == newLen_ && same(new_)) state = State::Applied;
    else if (len == oldLen_ && same(old_)) state = State::Original;
    if (!manual && state == State::Conflict && (context == 0 || matching * 2 < context)) return std::nullopt;
    if (!manual && context == 0 && len == 0 && !c.empty()) return std::nullopt;
    const bool exact = state != State::Conflict;
    const int score = context ? static_cast<int>((80 * matching + context / 2) / context) + (exact ? 20 : 0) : (exact ? 100 : 0);
    return Candidate{pos, len, matching, context, score, state};
}

std::optional<Candidate> Locator::at(const std::vector<uint8_t>& c, size_t pos, bool manual) const
{
    auto first = evaluate(c, pos, oldLen_, manual);
    if (oldLen_ == newLen_) return first;
    // Un changement de taille peut déjà être présent dans C : sa nouvelle longueur n'est retenue que si le
    // remplacement et ses voisins vont dans ce sens.
    auto second = evaluate(c, pos, newLen_, manual);
    if (second && second->state != State::Applied) second.reset();
    if (first && second && (second->score > first->score || (second->score == first->score && oldLen_ == 0))) return second;
    return first ? first : second;
}

void Locator::consider(const std::vector<uint8_t>& c, size_t pos, std::vector<Candidate>& best) const
{
    const auto candidate = at(c, pos, false);
    if (!candidate) return;
    auto key = [this](const Candidate& m) {
        return std::tuple{100 - m.score, m.pos > origin_ ? m.pos - origin_ : origin_ - m.pos, m.pos};
    };
    if (best.size() == kMaxCandidates && key(*candidate) >= key(best.back())) return;
    const auto where = std::partition_point(best.begin(), best.end(), [&](const Candidate& m) { return key(m) < key(*candidate); });
    if (where != best.end() && where->pos == pos) return;
    best.insert(where, *candidate);
    if (best.size() > kMaxCandidates) best.resize(kMaxCandidates);
}

std::vector<Candidate> Locator::exhaustive(const std::vector<uint8_t>& c, const std::atomic<bool>& stop) const
{
    std::vector<Candidate> best;
    // Positions visitées dans l'ordre du départage (de la plus proche de l'adresse de A à la plus lointaine) :
    // une zone répétitive donne vite les douze meilleures possibles.
    const size_t origin = std::min(origin_, c.size());
    const size_t farthest = std::max(origin, c.size() - origin);
    for (size_t distance = 0; distance <= farthest; ++distance) {
        if (distance % 4096 == 0 && stop.load(std::memory_order_relaxed)) break;
        if (distance <= origin) consider(c, origin - distance, best);
        if (distance > 0 && origin + distance <= c.size()) consider(c, origin + distance, best);
        if (best.size() == kMaxCandidates && best.back().score == 100) break;
    }
    return best;
}

std::vector<Locator::Seed> Locator::seeds() const
{
    std::vector<Seed> result;
    for (const bool left : {true, false}) {
        const auto& neighbours = left ? left_ : right_;
        for (size_t at = 0; at < neighbours.size(); at += 3) {
            const size_t n = std::min<size_t>(3, neighbours.size() - at);
            const Neighbour &first = neighbours[at], &last = neighbours[at + n - 1];
            if (n < 2 || last.distance - first.distance != n - 1) continue; // voisins contigus seulement
            std::vector<uint8_t> word;
            for (size_t k = 0; k < n; ++k) word.push_back(neighbours[at + k].value);
            if (left) {
                std::reverse(word.begin(), word.end());
                result.push_back({-static_cast<int64_t>(last.distance) - 1, std::move(word)});
            } else {
                result.push_back({static_cast<int64_t>(oldLen_ + first.distance), word});
                if (oldLen_ != newLen_) result.push_back({static_cast<int64_t>(newLen_ + first.distance), std::move(word)});
            }
        }
    }
    for (const auto& [bytes, len] : {std::pair{old_, oldLen_}, std::pair{new_, newLen_}})
        if (len >= 2) result.push_back({0, std::vector<uint8_t>(bytes, bytes + std::min<size_t>(len, 8))});
    return result;
}

std::vector<Candidate> Locator::locate(const std::vector<uint8_t>& c, const std::atomic<bool>& stop) const
{
    if (c.size() <= 65536) return exhaustive(c, stop);
    const auto words = seeds();
    if (words.empty()) return exhaustive(c, stop);
    std::vector<Candidate> best;
    consider(c, origin_, best);
    // Gros fichier : de courts motifs stables de chaque côté désignent les positions à noter. Un seul passage
    // complet les remplace quand ils sont absents ou trop fréquents.
    for (const auto& seed : words) {
        size_t repeats = 0;
        for (size_t i = findBytes(c.data(), c.size(), seed.word, 0); i < c.size(); i = findBytes(c.data(), c.size(), seed.word, i + 1)) {
            if (stop.load(std::memory_order_relaxed)) return {};
            if (++repeats > 4096) return exhaustive(c, stop);
            const int64_t pos = static_cast<int64_t>(i) - seed.relative;
            if (pos >= 0) consider(c, static_cast<size_t>(pos), best);
        }
        if (stop.load(std::memory_order_relaxed)) return {};
    }
    return best.empty() ? exhaustive(c, stop) : best;
}

// ====================================================================== recherche par similitude

SimilarResult findSimilar(const ByteSource& src, const Pattern& p, uint64_t begin, uint64_t end, int percent, size_t limit,
                          const std::function<bool()>& cancel)
{
    SimilarResult result;
    const size_t len = p.bytes.size();
    struct Known {
        size_t index;
        uint8_t value, mask;
    };
    auto fold = [&p](uint8_t v) { return p.caseInsensitive ? static_cast<uint8_t>(std::tolower(v)) : v; };
    std::vector<Known> known;
    for (size_t i = 0; i < len; ++i)
        if (p.mask[i]) known.push_back({i, static_cast<uint8_t>(fold(p.bytes[i]) & p.mask[i]), p.mask[i]});
    result.compared = known.size();
    if (known.empty() || limit == 0) return result;
    percent = std::clamp(percent, 0, 100);
    const size_t allowed = known.size() * static_cast<size_t>(100 - percent) / 100;
    if (allowed == 0) {
        // Rien n'est toléré : la recherche exacte, bien plus rapide.
        for (uint64_t at : findAll(src, p, begin, end, limit, cancel)) result.hits.push_back({at, known.size()});
        if (cancel && cancel()) return {};
        result.total = result.hits.size();
        return result;
    }

    // Les 'limit' meilleures positions : la moins bonne est en tête du tas, prête à céder sa place.
    std::priority_queue<std::pair<size_t, uint64_t>> best;
    constexpr size_t kChunk = 1 << 20;
    std::vector<uint8_t> buf;
    for (const auto& range : src.ranges()) {
        const uint64_t from = std::max(range.begin, begin), to = std::min(range.end, end);
        if (from >= to || to - from < len) continue;
        for (uint64_t at = from; at + len <= to; at += kChunk) {
            if (cancel && cancel()) return {};
            // Recouvrement : les positions à cheval sur deux blocs sont vues depuis le premier.
            const size_t n = static_cast<size_t>(std::min<uint64_t>(kChunk + len - 1, to - at));
            buf.resize(n);
            if (src.read(at, buf.data(), n) != n) continue; // bloc illisible
            if (p.caseInsensitive)
                for (auto& v : buf) v = static_cast<uint8_t>(std::tolower(v));
            for (size_t i = 0; i + len <= n; ++i) {
                if ((i & 0xFFFF) == 0 && cancel && cancel()) return {};
                size_t errors = 0;
                const uint8_t* window = buf.data() + i;
                // Abandon dès que le seuil ne peut plus être atteint.
                for (const auto& k : known)
                    if ((window[k.index] & k.mask) != k.value && ++errors > allowed) break;
                if (errors > allowed) continue;
                ++result.total;
                const std::pair<size_t, uint64_t> entry{errors, at + i};
                if (best.size() < limit) best.push(entry);
                else if (entry < best.top()) {
                    best.pop();
                    best.push(entry);
                }
            }
        }
    }
    result.hits.reserve(best.size());
    for (; !best.empty(); best.pop()) result.hits.push_back({best.top().second, known.size() - best.top().first});
    std::sort(result.hits.begin(), result.hits.end(), [](const SimilarHit& x, const SimilarHit& y) {
        return x.matching != y.matching ? x.matching > y.matching : x.offset < y.offset;
    });
    return result;
}

std::vector<Block> commonBlocks(const std::vector<const ByteSource*>& sources, uint64_t minimum, size_t limit, uint64_t* total,
                                const std::function<bool()>& cancel)
{
    std::vector<Block> blocks;
    if (total) *total = 0;
    if (sources.size() < 2) return blocks;
    uint64_t len = sources[0]->size();
    for (const auto* s : sources) len = std::min(len, s->size());
    minimum = std::max<uint64_t>(minimum, 1);
    constexpr size_t kChunk = 1 << 20;
    std::vector<std::vector<uint8_t>> bufs(sources.size(), std::vector<uint8_t>(kChunk));
    uint64_t start = 0;
    auto close = [&](uint64_t pos) {
        if (pos - start >= minimum) {
            if (total) ++*total;
            if (blocks.size() < limit) blocks.push_back({start, pos - start});
        }
        start = pos + 1;
    };
    for (uint64_t at = 0; at < len; at += kChunk) {
        if (cancel && cancel()) return blocks;
        const size_t n = static_cast<size_t>(std::min<uint64_t>(kChunk, len - at));
        bool readable = true;
        for (size_t s = 0; s < sources.size(); ++s) readable = sources[s]->read(sources[s]->base() + at, bufs[s].data(), n) == n && readable;
        bool same = readable;
        for (size_t s = 1; s < sources.size() && same; ++s) same = !std::memcmp(bufs[0].data(), bufs[s].data(), n);
        if (same) continue; // bloc entier identique : la suite en cours se prolonge
        for (size_t i = 0; i < n; ++i) {
            bool equal = readable;
            for (size_t s = 1; s < sources.size() && equal; ++s) equal = bufs[s][i] == bufs[0][i];
            if (!equal) close(at + i);
        }
    }
    close(len);
    return blocks;
}

} // namespace hex::report
