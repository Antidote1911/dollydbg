#include "labformula.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdio>
#include <random>
#include <unordered_map>

namespace cm {

namespace {

constexpr size_t kSamples = 16;
using Values = std::array<uint64_t, kSamples>;

struct ValuesHash {
    size_t operator()(const Values& v) const
    {
        uint64_t h = 0x9E3779B97F4A7C15ull;
        for (uint64_t x : v) {
            h = (h ^ x) * 0xFF51AFD7ED558CCDull;
            h ^= h >> 32;
        }
        return static_cast<size_t>(h);
    }
};

enum class Op : uint8_t { Arg, Const, Not, Neg, Add, Sub, Mul, And, Or, Xor, Shl, Shr, Sar, Rol, Div, Mod, LtU, LtS, Eq, Ne };

struct Node {
    Op op = Op::Const;
    int a = -1, b = -1;  // sous-expressions
    uint64_t value = 0;  // constante, ou numéro d'argument
};

class Search {
public:
    Search(int bits, const std::vector<Values>& args, const Values& target, std::vector<uint64_t> constants, const std::function<bool()>& cancel)
        : bits_(bits), mask_(bits == 64 ? ~0ull : (1ull << bits) - 1), cancel_(cancel)
    {
        for (size_t i = 0; i < kSamples; ++i) target_[i] = target[i] & mask_;
        boolean_ = std::all_of(target_.begin(), target_.end(), [](uint64_t v) { return v <= 1; });
        for (size_t a = 0; a < args.size(); ++a) {
            Values v;
            for (size_t i = 0; i < kSamples; ++i) v[i] = args[a][i] & mask_;
            add({Op::Arg, -1, -1, a}, v);
        }
        for (uint64_t c : constants) {
            Values v;
            v.fill(c & mask_);
            add({Op::Const, -1, -1, c & mask_}, v);
        }
    }

    // Par taille croissante, une seule expression par comportement : la plus courte.
    std::optional<std::string> run()
    {
        levels_ = {0, static_cast<int>(nodes_.size())};
        if (found_ < 0)
            for (int size = 2; size <= 7 && found_ < 0 && nodes_.size() < kMax; ++size) {
                for (int i = level(size - 1).first; i < level(size - 1).second && found_ < 0; ++i)
                    for (Op op : {Op::Not, Op::Neg}) unary(op, i);
                for (int left = 1; left <= size - 2 && found_ < 0; ++left) combine(left, size - 1 - left);
                levels_.push_back(static_cast<int>(nodes_.size()));
                if (cancel_ && cancel_()) return std::nullopt;
            }
        if (found_ < 0) meet();
        if (found_ < 0) return std::nullopt;
        return text(found_, true);
    }

    // Valeur de l'expression trouvée pour d'autres arguments.
    uint64_t evaluate(const std::vector<uint64_t>& args) const { return evaluate(found_, args); }

private:
    uint64_t evaluate(int i, const std::vector<uint64_t>& args) const
    {
        const Node& n = nodes_[static_cast<size_t>(i)];
        if (n.op == Op::Arg) return args[n.value] & mask_;
        if (n.op == Op::Const) return n.value;
        bool ok = true;
        const uint64_t a = evaluate(n.a, args);
        return apply(n.op, a, n.b >= 0 ? evaluate(n.b, args) : 0, ok);
    }

    static constexpr size_t kMax = 250000;
    std::pair<int, int> level(int size) const { return {levels_[static_cast<size_t>(size - 1)], levels_[static_cast<size_t>(size)]}; }

    uint64_t apply(Op op, uint64_t a, uint64_t b, bool& ok) const
    {
        const unsigned w = static_cast<unsigned>(bits_), s = static_cast<unsigned>(b & (w - 1));
        auto sign = [&](uint64_t v) { return static_cast<int64_t>(v << (64 - w)) >> (64 - w); };
        switch (op) {
        case Op::Not: return ~a & mask_;
        case Op::Neg: return (0 - a) & mask_;
        case Op::Add: return (a + b) & mask_;
        case Op::Sub: return (a - b) & mask_;
        case Op::Mul: return (a * b) & mask_;
        case Op::And: return a & b;
        case Op::Or: return a | b;
        case Op::Xor: return a ^ b;
        case Op::Shl: return (a << s) & mask_;
        case Op::Shr: return a >> s;
        case Op::Sar: return static_cast<uint64_t>(sign(a) >> s) & mask_;
        case Op::Rol: return s ? ((a << s) | (a >> (w - s))) & mask_ : a;
        case Op::Div:
        case Op::Mod:
            if (!b) {
                ok = false;
                return 0;
            }
            return op == Op::Div ? a / b : a % b;
        case Op::LtU: return a < b;
        case Op::LtS: return sign(a) < sign(b);
        case Op::Eq: return a == b;
        case Op::Ne: return a != b;
        default: return 0;
        }
    }

    void add(const Node& n, const Values& v)
    {
        if (nodes_.size() >= kMax || !seen_.try_emplace(v, static_cast<int>(nodes_.size())).second) return;
        if (v == target_) found_ = static_cast<int>(nodes_.size());
        nodes_.push_back(n);
        values_.push_back(v);
    }

    void unary(Op op, int i)
    {
        Values v;
        bool ok = true;
        for (size_t k = 0; k < kSamples; ++k) v[k] = apply(op, values_[static_cast<size_t>(i)][k], 0, ok);
        add({op, i, -1, 0}, v);
    }

    void binary(Op op, int i, int j)
    {
        const Values &a = values_[static_cast<size_t>(i)], &b = values_[static_cast<size_t>(j)];
        Values v;
        bool ok = true;
        for (size_t k = 0; k < kSamples && ok; ++k) v[k] = apply(op, a[k], b[k], ok);
        if (ok) add({op, i, j, 0}, v);
    }

    void combine(int left, int right)
    {
        const auto [lb, le] = level(left);
        const auto [rb, re] = level(right);
        for (int i = lb; i < le; ++i) {
            if ((i & 63) == 0 && cancel_ && cancel_()) return;
            for (int j = rb; j < re; ++j) {
                if (found_ >= 0 || nodes_.size() >= kMax) return;
                if (left <= right && (left < right || i <= j))
                    for (Op op : {Op::Add, Op::Xor, Op::And, Op::Or, Op::Mul}) binary(op, i, j);
                binary(Op::Sub, i, j);
                const Node r = nodes_[static_cast<size_t>(j)]; // copie : le tableau grandit pendant la boucle
                if (r.op == Op::Const && r.value && r.value < static_cast<uint64_t>(bits_))
                    for (Op op : {Op::Shl, Op::Shr, Op::Sar, Op::Rol}) binary(op, i, j);
                else if (r.op == Op::Arg)
                    for (Op op : {Op::Shl, Op::Shr, Op::Sar}) binary(op, i, j);
                if ((r.op == Op::Const && r.value > 2) || r.op == Op::Arg)
                    for (Op op : {Op::Div, Op::Mod}) binary(op, i, j);
                if (boolean_)
                    for (Op op : {Op::Eq, Op::Ne, Op::LtU, Op::LtS}) binary(op, i, j);
            }
        }
    }

    // Dernière étape : pour chaque expression connue e, celle qui manque pour faire e + ? , e - ?, e ^ ? = résultat est
    // calculée puis cherchée dans la table. On atteint ainsi des expressions deux fois plus longues.
    void meet()
    {
        const int n = static_cast<int>(nodes_.size());
        for (int i = 0; i < n && found_ < 0; ++i) {
            if ((i & 4095) == 0 && cancel_ && cancel_()) return;
            for (Op op : {Op::Add, Op::Sub, Op::Xor}) {
                Values need;
                for (size_t k = 0; k < kSamples; ++k) {
                    const uint64_t e = values_[static_cast<size_t>(i)][k], t = target_[k];
                    need[k] = (op == Op::Add ? t - e : op == Op::Sub ? e - t : t ^ e) & mask_;
                }
                if (auto it = seen_.find(need); it != seen_.end()) {
                    found_ = n;
                    nodes_.push_back({op, i, it->second, 0});
                    break;
                }
            }
        }
    }

    std::string text(int i, bool top = false) const
    {
        const Node& n = nodes_[static_cast<size_t>(i)];
        static const char* names[] = {"x", "y", "z", "t"};
        auto wrap = [&](const std::string& s) { return top ? s : "(" + s + ")"; };
        // « a + (b + c) » : parenthèses inutiles quand l'opération est associative.
        auto side = [&](int child) {
            const bool flat = nodes_[static_cast<size_t>(child)].op == n.op &&
                              (n.op == Op::Add || n.op == Op::Xor || n.op == Op::And || n.op == Op::Or || n.op == Op::Mul);
            return text(child, flat);
        };
        auto bin = [&](const char* op) { return wrap(side(n.a) + " " + op + " " + side(n.b)); };
        switch (n.op) {
        case Op::Arg: return names[n.value];
        case Op::Const: {
            if (n.value < 10) return std::to_string(n.value);
            char b[24];
            std::snprintf(b, sizeof b, "0x%llX", static_cast<unsigned long long>(n.value));
            return b;
        }
        case Op::Not: return "~" + text(n.a);
        case Op::Neg: return "-" + text(n.a);
        case Op::Add: return bin("+");
        case Op::Sub: return bin("-");
        case Op::Mul: return bin("*");
        case Op::And: return bin("&");
        case Op::Or: return bin("|");
        case Op::Xor: return bin("^");
        case Op::Shl: return bin("<<");
        case Op::Shr: return bin(">>");
        case Op::Sar: return "sar(" + text(n.a, true) + ", " + text(n.b, true) + ")";
        case Op::Rol: return "rol(" + text(n.a, true) + ", " + std::to_string(nodes_[static_cast<size_t>(n.b)].value) + ")";
        case Op::Div: return bin("/");
        case Op::Mod: return bin("%");
        case Op::LtU: return bin("<");
        case Op::LtS: return "signed" + std::string("(") + text(n.a, true) + " < " + text(n.b, true) + ")";
        case Op::Eq: return bin("==");
        case Op::Ne: return bin("!=");
        }
        return {};
    }

    int bits_;
    uint64_t mask_;
    const std::function<bool()>& cancel_;
    Values target_{};
    bool boolean_ = false;
    std::vector<Node> nodes_;
    std::vector<Values> values_;
    std::unordered_map<Values, int, ValuesHash> seen_;
    std::vector<int> levels_;
    int found_ = -1;
};

std::string hexText(uint64_t v)
{
    char b[24];
    std::snprintf(b, sizeof b, v < 10 ? "%llu" : "0x%llX", static_cast<unsigned long long>(v));
    return b;
}

} // namespace

std::optional<LabFormula> findFormula(int arguments, const LabOracle& oracle, const std::vector<uint64_t>& hints, const std::function<bool()>& cancel)
{
    const size_t n = static_cast<size_t>(std::clamp(arguments, 1, 3));
    static const char* names[] = {"x", "y", "z"};
    LabFormula out;
    out.used.assign(n, false);
    std::mt19937_64 rng(1911);
    bool failed = false;
    auto ask = [&](const std::vector<uint64_t>& a) -> uint64_t {
        if (failed || (cancel && cancel())) {
            failed = true;
            return 0;
        }
        ++out.checks;
        const auto r = oracle(a);
        if (!r) failed = true;
        return r.value_or(0);
    };

    // Échantillons : cas limites (égalités, zéros, signes), petites valeurs, puis valeurs quelconques.
    std::vector<std::vector<uint64_t>> points;
    const uint64_t edge[][3] = {{0, 0, 0}, {1, 0, 2}, {0, 1, 1}, {5, 5, 5}, {~0ull, 1, 0}, {7, 200, 3}, {200, 7, 31}};
    for (const auto& e : edge) points.push_back({e, e + n});
    while (points.size() < kSamples) {
        std::vector<uint64_t> p(n);
        for (auto& v : p) v = points.size() < 10 ? rng() & 0xFFFF : rng();
        points.push_back(p);
    }
    Values raw{};
    for (size_t i = 0; i < kSamples; ++i) raw[i] = ask(points[i]);
    if (failed) return std::nullopt;

    // De quoi dépend le résultat, et à quel point un bit d'entrée le brouille. Largeur : la moitié haute compte-t-elle ?
    int changed = 0, trials = 0;
    bool highInput = false;
    for (size_t a = 0; a < n; ++a)
        for (int k = 0; k < 24; ++k) {
            auto p = points[10 + static_cast<size_t>(k) % 6];
            const int bit = k < 16 ? k * 2 : 32 + (k - 16) * 4;
            p[a] ^= 1ull << bit;
            const uint64_t d = ask(p) ^ raw[10 + static_cast<size_t>(k) % 6];
            if (failed) return std::nullopt;
            if (d) out.used[a] = true;
            if (bit >= 32) highInput = highInput || d;
            else {
                changed += std::popcount(d);
                ++trials;
            }
        }
    const bool highOutput = std::any_of(raw.begin(), raw.end(), [](uint64_t v) { return v >> 32; });
    std::vector<int> widths;
    if (highOutput || highInput) widths = {64, 32, 8};
    else widths = {32, 64, 8};
    out.avalanche = trials ? double(changed) / trials / (highOutput ? 64 : 32) : 0;

    std::vector<Values> args(n);
    for (size_t a = 0; a < n; ++a)
        for (size_t i = 0; i < kSamples; ++i) args[a][i] = points[i][a];
    auto verify = [&](const std::function<uint64_t(const std::vector<uint64_t>&)>& f, uint64_t mask) {
        for (size_t i = 0; i < kSamples; ++i)
            if ((f(points[i]) ^ raw[i]) & mask) return false;
        for (int i = 0; i < 24; ++i) {
            std::vector<uint64_t> p(n);
            for (auto& v : p) v = i < 8 ? rng() & 0xFF : rng();
            if ((f(p) ^ ask(p)) & mask || failed) return false;
        }
        return true;
    };

    for (int bits : widths) {
        const uint64_t mask = bits == 64 ? ~0ull : (1ull << bits) - 1;
        out.bits = bits;
        // a*x + b*y + c, avec des coefficients quelconques.
        const uint64_t c = raw[0];
        std::vector<uint64_t> k(n);
        for (size_t a = 0; a < n; ++a) {
            std::vector<uint64_t> p(n, 0);
            p[a] = 1;
            k[a] = ask(p) - c;
        }
        if (failed) return std::nullopt;
        const bool affine = verify([&](const std::vector<uint64_t>& p) {
            uint64_t r = c;
            for (size_t a = 0; a < n; ++a) r += k[a] * p[a];
            return r;
        }, mask);
        if (failed) return std::nullopt;
        if (affine) {
            // Coefficient écrit avec son signe le plus court.
            for (size_t a = 0; a <= n; ++a) {
                uint64_t v = (a < n ? k[a] : c) & mask;
                if (!v) continue;
                const uint64_t neg = (0 - v) & mask;
                const bool minus = neg < v;
                if (minus) v = neg;
                out.text += out.text.empty() ? (minus ? "-" : "") : (minus ? " - " : " + ");
                if (a == n) out.text += hexText(v);
                else out.text += (v == 1 ? "" : hexText(v) + " * ") + names[a];
            }
            if (out.text.empty()) out.text = "0";
            return out;
        }

        std::vector<uint64_t> constants{0, 1, 2, 3, 4, 5, 8, 16};
        for (uint64_t v : {raw[0], raw[1] - raw[0]}) constants.push_back(v);
        for (size_t i = 0; i < hints.size() && constants.size() < 22; ++i) constants.push_back(hints[i]);
        Search search(bits, args, raw, constants, cancel);
        if (auto text = search.run()) {
            // Vérifiée sur des valeurs neuves : 16 échantillons peuvent coïncider par hasard.
            if (verify([&](const std::vector<uint64_t>& p) { return search.evaluate(p); }, mask)) {
                out.text = *text;
                return out;
            }
            if (failed) return std::nullopt;
        }
        if (cancel && cancel()) return std::nullopt;
    }

    // Linéaire pour le XOR : f(a ^ b) ^ f(a) ^ f(b) ^ f(0) == 0.
    out.bits = highOutput || highInput ? 64 : 32;
    out.linear = true;
    for (int i = 0; i < 24 && out.linear; ++i) {
        std::vector<uint64_t> a(n), b(n), ab(n);
        for (size_t j = 0; j < n; ++j) {
            a[j] = rng();
            b[j] = rng();
            ab[j] = a[j] ^ b[j];
        }
        out.linear = (ask(a) ^ ask(b) ^ ask(ab) ^ raw[0]) == 0;
    }
    if (failed) return std::nullopt;
    return out;
}

} // namespace cm
