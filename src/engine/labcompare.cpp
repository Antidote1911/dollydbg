// Labo : à quoi l'entrée est-elle comparée ?
//
// La fonction est suivie pas à pas avec l'entrée, puis avec une entrée voisine. Dans chaque comparaison, le côté qui
// change vient de l'entrée ; l'autre est la valeur attendue. Quand la valeur comparée est faite des octets mêmes de
// l'entrée, la valeur attendue les remplace et l'on recommence : la comparaison suivante se découvre à son tour, par
// blocs de 8 ou 16 octets aussi bien que par caractères. Une valeur calculée octet par octet (XOR, décalage…) se résout
// en essayant toutes les valeurs ; un mélange de plusieurs octets (hachage) est seulement montré.
#include "lab.hpp"

#include "debugger.hpp"
#include "disasm.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <string_view>
#include <unordered_map>

namespace cm {

namespace {

using Bytes = std::vector<uint8_t>;
constexpr size_t kLongest = 1024; // entrée, et octets relevés d'un appel

struct Event {
    uint64_t at = 0;
    size_t step = 0; // rang dans le chemin
    bool call = false, vector = false;
    Bytes a, b;
    Bytes afterA, afterB; // memcmp : le texte qui suit, au-delà de la taille comparée
};

struct Trace {
    std::vector<uint64_t> path;
    std::vector<Event> events;
    LabOutcome outcome;
};

bool oneOf(std::string_view s, std::initializer_list<std::string_view> list) { return std::find(list.begin(), list.end(), s) != list.end(); }

bool allZero(const Bytes& b) { return std::all_of(b.begin(), b.end(), [](uint8_t v) { return v == 0; }); }

uint64_t number(const Bytes& b)
{
    uint64_t v = 0;
    std::memcpy(&v, b.data(), std::min<size_t>(b.size(), 8));
    return v;
}

Bytes toBytes(uint64_t v, size_t n)
{
    Bytes out(n);
    std::memcpy(out.data(), &v, std::min<size_t>(n, 8));
    return out;
}

// Taille d'un registre général d'après son nom : rax 8, eax et r8d 4, ax et r8w 2, al, sil et r8b 1.
size_t registerSize(std::string_view name)
{
    if (name.empty() || registerFamily(name) < 0) return 0;
    if (name[0] == 'e') return 4;
    const char last = name.back();
    if (name[0] == 'r') return last == 'd' && name.size() > 2 && name[1] >= '0' && name[1] <= '9' ? 4 : last == 'w' ? 2 : last == 'b' ? 1 : 8;
    return last == 'l' || last == 'h' ? 1 : 2;
}

// Le voisin d'un caractère dans sa classe : un contrôle du genre isalpha() prend le même chemin.
uint8_t neighbour(uint8_t c)
{
    if (c == 'z' || c == 'Z' || c == '9') return static_cast<uint8_t>(c - 1);
    if ((c >= 'a' && c < 'z') || (c >= 'A' && c < 'Z') || (c >= '0' && c < '9')) return static_cast<uint8_t>(c + 1);
    return c == 1 ? 3 : static_cast<uint8_t>(c ^ 1);
}

class Comparer {
public:
    Comparer(Lab& lab, const LabCompareSetup& setup, uint64_t begin, uint64_t end)
        : lab_(lab), run_(setup.run), setup_(setup), calls_(setup.calls), abi_(setup.abi)
    {
        run_.stepBegin = begin;
        run_.stepEnd = end;
        run_.changes = false;
    }

    bool resizable() const { return run_.call.has_value() || !setup_.refs.empty(); }

    // Fonction de comparaison appelée par cette instruction, déjà décodée par un essai.
    const LabCompareCall* callAt(uint64_t at) const
    {
        const auto it = known_.find(at);
        return it == known_.end() ? nullptr : it->second;
    }

    Trace trace(const Bytes& input)
    {
        Trace t;
        LabRun run = run_;
        write(run, input);
        run.onStep = [&](const CpuRegisters& r) {
            t.path.push_back(r.rip);
            if (const auto& ins = decode(r.rip, r.cs != 0x23)) observe(*ins, r, t);
            return true;
        };
        t.outcome = lab_.run(run);
        std::erase_if(t.events, [&](const Event& e) { return !e.call && !testsEquality(t, e); });
        return t;
    }

private:
    void write(LabRun& run, const Bytes& input) const
    {
        const size_t units = input.size() / setup_.unit;
        if (run.call && setup_.lengthArgument && *setup_.lengthArgument < run.call->args.size()) run.call->args[*setup_.lengthArgument] = units;
        uint64_t at = setup_.address;
        Bytes bytes = input;
        if (!setup_.refs.empty()) {
            for (size_t i = 0; i < setup_.unit; ++i) bytes.push_back(0); // zéro final
            // Trop long pour sa place : ailleurs, dans la mémoire propre aux doubles.
            if (std::any_of(setup_.refs.begin(), setup_.refs.end(), [&](const LabStringRef& r) { return units > r.room; })) at = lab_.input() + Lab::kBuffer / 2;
            const size_t word = lab_.is64() ? 8 : 4;
            for (const LabStringRef& r : setup_.refs) {
                run.writes.push_back({r.pointer, toBytes(at, word)});
                run.writes.push_back({r.size, toBytes(units, word)});
            }
        }
        run.writes.push_back({at, std::move(bytes)});
    }

    const LabCompareCall* compareCall(const Instruction& ins, const CpuRegisters& r, bool is64)
    {
        if (calls_.empty() || (!ins.isCall && !(ins.isJump && !ins.conditional))) return nullptr;
        if (const auto it = known_.find(ins.address); it != known_.end() && ins.target) return it->second;
        auto at = [&](uint64_t a) -> const LabCompareCall* {
            const auto it = calls_.find(a);
            return it == calls_.end() ? nullptr : &it->second;
        };
        uint64_t to = ins.target.value_or(0);
        const LabCompareCall* found = nullptr;
        if (!to && ins.mem.present) {
            if (const auto slot = effectiveAddress(ins, r, is64)) {
                found = at(*slot);
                lab_.readStep(*slot, &to, is64 ? 8 : 4);
            }
        } else if (const int f = to ? -1 : registerFamily(ins.operands); f >= 0 && f < 16) {
            to = registerValue(r, static_cast<uint8_t>(f));
        }
        if (!found && to) found = at(to);
        for (int hop = 0; !found && to && hop < 2; ++hop) { // souche : endbr64, jmp [case]
            const auto& stub = decode(to, is64);
            if (!stub) break;
            if (stub->mnemonic.starts_with("endbr")) {
                to = stub->end();
                continue;
            }
            if (stub->isJump)
                if (const auto slot = stub->fixedAddress(is64)) found = at(*slot);
            break;
        }
        known_[ins.address] = found;
        return found;
    }

    // Les deux côtés d'un appel ; faux si un pointeur ne mène nulle part.
    bool sides(const LabCompareCall& call, const CpuRegisters& r, bool is64, bool jumped, Event& e) const
    {
        const size_t word = is64 ? 8 : 4;
        size_t next = 0;
        auto argument = [&]() -> uint64_t {
            static constexpr uint8_t sysv[] = {5, 4, 3, 2, 8, 9}, windows[] = {2, 3, 8, 9}; // rdi, rsi, rdx, rcx ; rcx, rdx, r8
            const size_t i = next++;
            if (is64) return i < 4 ? registerValue(r, (abi_ == LabAbi::Windows ? windows : sysv)[i]) : 0;
            uint32_t v = 0;
            lab_.readStep(r.rsp + 4 * i + (jumped ? 4 : 0), &v, 4);
            return v;
        };
        auto pointer = [&](uint64_t a) {
            uint64_t v = 0;
            lab_.readStep(a, &v, word);
            return v;
        };
        auto block = [&](uint64_t at, uint64_t n, Bytes& out) {
            if (n > kLongest) return false;
            out = memory(at, static_cast<size_t>(n));
            return out.size() == n;
        };
        const bool bounded = call.a == LabCompareSide::Bytes || call.a == LabCompareSide::Bounded;
        std::array<bool, 2> wide{};
        std::array<uint64_t, 2> plain{};
        for (int k = 0; k < 2; ++k) {
            Bytes& out = k ? e.b : e.a;
            const LabCompareSide side = k ? call.b : call.a;
            switch (side) {
            case LabCompareSide::Bytes:
            case LabCompareSide::Bounded: plain[size_t(k)] = argument(); break;
            case LabCompareSide::Text: out = text(argument(), kLongest); break;
            case LabCompareSide::View8:
            case LabCompareSide::View16: {
                uint64_t x = argument(), y = 0;
                if (is64 && abi_ == LabAbi::Windows) { // 16 octets : passés par adresse
                    y = pointer(x + 8);
                    x = pointer(x);
                } else {
                    y = argument();
                }
                if (x > y) std::swap(x, y); // la taille, plus petite que toute adresse, d'abord
                wide[size_t(k)] = side == LabCompareSide::View16;
                if (x > kLongest || !block(y, x * (wide[size_t(k)] ? 2 : 1), out)) return false;
                break;
            }
            case LabCompareSide::QtString:
            case LabCompareSide::StdString: {
                const uint64_t object = argument() + (side == LabCompareSide::QtString ? word : 0);
                wide[size_t(k)] = side == LabCompareSide::QtString;
                const uint64_t n = pointer(object + word);
                if (n > kLongest || !block(pointer(object), n * (wide[size_t(k)] ? 2 : 1), out)) return false;
                break;
            }
            }
        }
        if (bounded) {
            const auto most = static_cast<size_t>(std::min<uint64_t>(argument(), kLongest));
            for (int k = 0; k < 2; ++k) (k ? e.b : e.a) = call.a == LabCompareSide::Bytes ? memory(plain[size_t(k)], most) : text(plain[size_t(k)], most);
            if (call.a == LabCompareSide::Bytes) {
                e.afterA = text(plain[0] + most, 256);
                e.afterB = text(plain[1] + most, 256);
            }
        }
        for (int k = 0; k < 2; ++k) // Latin-1 face à de l'UTF-16
            if (!wide[size_t(k)] && wide[size_t(1 - k)]) {
                Bytes& out = k ? e.b : e.a;
                Bytes grown;
                for (const uint8_t c : out) grown.insert(grown.end(), {c, 0});
                out = std::move(grown);
            }
        return true;
    }

    const std::optional<Instruction>& decode(uint64_t at, bool is64)
    {
        auto [it, fresh] = decoded_.try_emplace(at);
        if (fresh) {
            uint8_t code[15];
            size_t n = sizeof code;
            while (n && !lab_.read(at, code, n)) --n;
            if (auto list = disassemble(code, n, at, is64, 1); !list.empty()) it->second = std::move(list[0]);
        }
        return it->second;
    }

    Bytes memory(uint64_t at, size_t n) const
    {
        Bytes out(std::min(n, kLongest));
        while (!out.empty() && !lab_.readStep(at, out.data(), out.size())) out.resize(out.size() / 2);
        return out;
    }

    Bytes text(uint64_t at, size_t most) const
    {
        Bytes out;
        while (out.size() < most) {
            const size_t n = std::min<size_t>(most - out.size(), 64 - (at + out.size()) % 64); // sans franchir de page
            Bytes part(n);
            if (!lab_.readStep(at + out.size(), part.data(), n)) break;
            const auto zero = std::find(part.begin(), part.end(), uint8_t(0));
            out.insert(out.end(), part.begin(), zero);
            if (zero != part.end()) break;
        }
        return out;
    }

    void observe(const Instruction& ins, const CpuRegisters& r, Trace& t)
    {
        const bool is64 = r.cs != 0x23;
        if (const LabCompareCall* c = compareCall(ins, r, is64)) {
            Event e{ins.address, t.path.size() - 1, true, false, {}, {}, {}, {}};
            if (sides(*c, r, is64, !ins.isCall, e)) t.events.push_back(std::move(e));
            return;
        }
        std::string_view m = ins.mnemonic;
        if (m.starts_with("v")) m.remove_prefix(1);
        const bool vector = oneOf(m, {"pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpeqq", "pxor"});
        if (!vector && !oneOf(ins.mnemonic, {"cmp", "sub", "xor"})) return;
        // Les deux derniers opérandes : la forme AVX nomme d'abord la destination.
        const std::string_view all = ins.operands;
        const auto comma = all.rfind(", ");
        if (comma == std::string_view::npos) return;
        std::string_view left = all.substr(0, comma);
        const std::string_view right = all.substr(comma + 2);
        if (const auto before = left.rfind(", "); before != std::string_view::npos) left = left.substr(before + 2);
        if (left == right) return; // mise à zéro
        Event e{ins.address, t.path.size() - 1, false, vector, {}, {}, {}, {}};
        size_t size = vector ? 16 : std::max(registerSize(left), registerSize(right));
        if (!size) size = ins.mem.size;
        if (!size || size > 16) return;
        for (const auto& [name, side] : {std::pair{left, &e.a}, std::pair{right, &e.b}}) {
            if (name.find('[') != std::string_view::npos) {
                const auto at = effectiveAddress(ins, r, is64);
                if (!at) return;
                *side = memory(*at, size); // registres ymm : la moitié basse
            } else if (vector) {
                const auto digits = name.find_first_of("0123456789");
                if (digits == std::string_view::npos) return;
                const auto v = lab_.vectorStep(std::atoi(std::string(name.substr(digits)).c_str()));
                if (!v) return;
                side->assign(v->begin(), v->end());
            } else if (const int f = registerFamily(name); f >= 0 && f < 16) {
                const bool high = name.size() == 2 && name[1] == 'h';
                *side = toBytes(registerValue(r, static_cast<uint8_t>(f)) >> (high ? 8 : 0), size);
            } else if (ins.imm) {
                *side = toBytes(static_cast<uint64_t>(*ins.imm), size);
            }
            if (side->size() != size) return;
        }
        t.events.push_back(std::move(e));
    }

    // La suite du code demande-t-elle « égal ou différent » ? Sinon c'est un calcul, ou un contrôle d'intervalle.
    bool testsEquality(const Trace& t, const Event& e)
    {
        const auto& ins = decoded_.at(e.at);
        const bool isXor = !e.vector && ins->mnemonic == "xor";
        if (isXor && e.a.size() < 4) return false; // déchiffrement octet par octet
        bool combined = !e.vector;
        for (size_t i = e.step + 1; i < std::min(t.path.size(), e.step + 14); ++i) {
            const auto it = decoded_.find(t.path[i]);
            if (it == decoded_.end() || !it->second) return false;
            const Instruction& next = *it->second;
            const std::string_view m = next.mnemonic;
            if (oneOf(m, {"pmovmskb", "vpmovmskb", "ptest", "vptest"})) {
                combined = true;
                continue;
            }
            if (combined && oneOf(m, {"je", "jne", "jz", "jnz", "sete", "setne", "setz", "setnz", "cmove", "cmovne", "cmovz", "cmovnz"})) return true;
            if (next.isCall || next.isRet || (next.isJump && next.conditional)) return false;
            // Un bloc comparé en plusieurs morceaux : xor, xor, or, jne.
            if (isXor ? oneOf(m, {"cmp", "add", "sub", "and", "inc", "dec", "shl", "shr", "neg"}) : !e.vector && oneOf(m, {"cmp", "test", "add", "sub", "and", "or", "xor", "inc", "dec", "shl", "shr", "neg"})) return false;
        }
        return false;
    }

    Lab& lab_;
    LabRun run_;
    const LabCompareSetup& setup_;
    const LabCompareCalls& calls_;
    std::unordered_map<uint64_t, const LabCompareCall*> known_;
    LabAbi abi_;
    std::unordered_map<uint64_t, std::optional<Instruction>> decoded_;
};

// Nombre de comparaisons que deux essais ont faites par le même chemin.
size_t commonEvents(const Trace& x, const Trace& y)
{
    const size_t steps = static_cast<size_t>(std::mismatch(x.path.begin(), x.path.end(), y.path.begin(), y.path.end()).first - x.path.begin());
    size_t n = 0;
    while (n < x.events.size() && n < y.events.size() && x.events[n].step < steps && x.events[n].step == y.events[n].step) ++n;
    return n;
}

} // namespace

static std::optional<LabComparisons> compareIn(Lab& lab, const LabCompareSetup& setup, uint64_t begin, uint64_t end, const LabProgress& progress)
{
    const Bytes& start = setup.input;
    const size_t unit = setup.unit;
    if (start.empty() || start.size() > kLongest || !unit || start.size() % unit) return std::nullopt;
    Comparer comparer(lab, setup, begin, end);
    const bool resizable = comparer.resizable();
    // En caractères ; un texte C s'arrête au premier zéro.
    auto lengthOf = [&](const Bytes& input) {
        return !setup.refs.empty() || unit > 1 ? input.size() / unit : static_cast<size_t>(std::find(input.begin(), input.end(), uint8_t(0)) - input.begin());
    };
    LabComparisons out;
    out.input = start;
    out.unit = unit;
    out.decided.assign(start.size(), false);
    std::vector<size_t> lengths; // déjà essayées
    Bytes tail;                  // suite du texte attendu, quand toute l'entrée vient d'être comparée à son début
    uint64_t tailAt = 0;

    auto record = [&](LabComparison c) {
        for (const auto& k : out.list)
            if (k.at == c.at && k.length == c.length && k.offset == c.offset && k.expected == c.expected && (c.offset || k.value == c.value)) return;
        if (out.list.size() < 500) out.list.push_back(std::move(c));
    };

    for (int round = 0; round < 300; ++round) {
        if (progress && !progress(std::min(0.95, double(std::count(out.decided.begin(), out.decided.end(), true)) / double(out.input.size())))) return std::nullopt;
        const Trace now = comparer.trace(out.input);
        if (now.outcome.end == LabEnd::Lost || now.path.empty()) return std::nullopt;
        if (!round) out.before = now.outcome;
        out.after = now.outcome;

        Bytes other = out.input;
        for (size_t i = 0; i < other.size(); ++i)
            if (!out.decided[i] && other[i]) other[i] = neighbour(other[i]);
        bool patched = false;
        if (other != out.input) {
            const Trace beside = comparer.trace(other);
            const size_t n = commonEvents(now, beside);
            size_t vectorStep = 0; // dernière comparaison vectorielle : celle de son masque n'apprend rien
            for (size_t k = 0; k < n && !patched; ++k) {
                const Event &e = now.events[k], &f = beside.events[k];
                if (e.vector) vectorStep = e.step + 1;
                const bool a = e.a != f.a, b = e.b != f.b;
                if (a == b) continue; // sans rapport avec l'entrée, ou entrée comparée à elle-même
                if (!e.vector && !e.call && vectorStep && e.step + 1 - vectorStep <= 8) continue;
                const Bytes &value = a ? e.a : e.b, &expected = a ? e.b : e.a;
                if (allZero(expected)) continue; // fin de texte, pointeur nul
                LabComparison c;
                c.at = e.at;
                c.value = value;
                c.expected = expected;
                c.call = e.call;

                // Où ces octets sont-ils dans l'entrée ? Un caractère élargi à 32 bits n'en occupe qu'un.
                Bytes hay = out.input;
                if (resizable) hay.resize(hay.size() + 16); // des zéros suivent
                std::vector<size_t> widths{value.size()};
                if (!e.call && !e.vector)
                    for (size_t w = value.size() / 2; w; w /= 2) {
                        auto wide = [w](const Bytes& v) { return std::any_of(v.begin() + long(w), v.end(), [](uint8_t x) { return x != 0; }); };
                        if (wide(value) || wide(expected)) break;
                        widths.push_back(w);
                    }
                for (const size_t w : widths) {
                    if (!w || c.offset) break;
                    for (const bool swapped : {false, true}) {
                        if (c.offset || (swapped && (e.call || e.vector || w < 2))) break;
                        Bytes needle(value.begin(), value.begin() + long(w));
                        if (swapped) std::reverse(needle.begin(), needle.end());
                        int tries = 0;
                        for (size_t o = 0; o < out.input.size() && o + w <= hay.size() && tries < 16 && !c.offset; ++o) {
                            if (out.decided[o] || !out.input[o] || !std::equal(needle.begin(), needle.end(), hay.begin() + long(o))) continue;
                            // Changer ce seul octet doit changer cette seule valeur : la ressemblance ne suffit pas.
                            ++tries;
                            Bytes probe = out.input;
                            probe[o] = neighbour(probe[o]);
                            const Trace t = comparer.trace(probe);
                            if (commonEvents(now, t) <= k || (a ? t.events[k].a : t.events[k].b) == value) continue;
                            c.offset = o;
                            c.swapped = swapped;
                            c.value = needle;
                            if (!e.call) c.expected.resize(w);
                            if (swapped) std::reverse(c.expected.begin(), c.expected.end());
                        }
                    }
                }
                if (!c.offset) {
                    // Valeur calculée : de quels octets, et lequel décide de chacun des siens ?
                    auto valueOf = [&](const Trace& t) { return a ? t.events[k].a : t.events[k].b; };
                    std::vector<std::optional<size_t>> owner(value.size());
                    bool separate = value.size() == expected.size();
                    for (size_t i = 0; i < std::min<size_t>(out.input.size(), 64); ++i) {
                        if (out.decided[i] || !out.input[i]) continue;
                        Bytes probe = out.input;
                        probe[i] = neighbour(probe[i]);
                        const Trace t = comparer.trace(probe);
                        if (commonEvents(now, t) <= k) continue;
                        const Bytes v = valueOf(t);
                        if (v == value) continue;
                        c.from.push_back(i);
                        if (v.size() != value.size()) {
                            separate = false;
                            continue;
                        }
                        size_t touched = 0, where = 0;
                        for (size_t j = 0; j < v.size(); ++j)
                            if (v[j] != value[j]) {
                                ++touched;
                                where = j;
                            }
                        if (touched != 1 || owner[where]) separate = false;
                        else owner[where] = i;
                    }
                    for (size_t j = 0; separate && j < value.size(); ++j)
                        if (value[j] != expected[j] && !owner[j]) separate = false;
                    if (separate && value != expected && !c.from.empty()) {
                        Bytes solution = out.input;
                        std::vector<bool> found(value.size());
                        for (int trial = 0; trial < 255; ++trial) { // caractères imprimables d'abord
                            if (progress && !progress(0.5)) return std::nullopt;
                            const auto v = static_cast<uint8_t>(trial < 95 ? 32 + trial : trial < 126 ? trial - 94 : trial + 1);
                            Bytes probe = out.input;
                            for (const auto& o : owner)
                                if (o) probe[*o] = v;
                            const Trace t = comparer.trace(probe);
                            if (commonEvents(now, t) <= k) continue;
                            const Bytes got = valueOf(t);
                            for (size_t j = 0; j < got.size() && j < expected.size(); ++j)
                                if (owner[j] && !found[j] && got[j] == expected[j]) {
                                    found[j] = true;
                                    solution[*owner[j]] = v;
                                }
                        }
                        const Trace t = comparer.trace(solution);
                        c.solved = commonEvents(now, t) > k && valueOf(t) == expected;
                        if (c.solved) {
                            out.input = solution;
                            for (const size_t i : c.from) out.decided[i] = true;
                            patched = true;
                        }
                    }
                    record(c);
                    continue;
                }
                record(c);
                // Un séparateur cherché tout le long de l'entrée n'est pas une valeur à y mettre.
                if (c.expected.size() == 1 && !e.call &&
                    std::count_if(now.events.begin(), now.events.end(), [&](const Event& x) { return x.at == e.at && (a ? x.b : x.a) == expected; }) > 1)
                    continue;
                const size_t o = *c.offset, stop = o + c.expected.size();
                // strcmp : le texte comparé va jusqu'au bout de l'entrée, qui prend la longueur attendue.
                const auto* call = e.call ? comparer.callAt(e.at) : nullptr;
                const bool whole = call && call->a != LabCompareSide::Bytes && call->a != LabCompareSide::Bounded;
                if (stop > out.input.size() && !resizable) continue;
                if (stop > kLongest || stop % unit) continue;
                if (stop > out.input.size() || (whole && resizable)) {
                    out.input.resize(stop);
                    out.decided.resize(stop);
                }
                std::copy(c.expected.begin(), c.expected.end(), out.input.begin() + long(o));
                if (call && call->a == LabCompareSide::Bytes && unit == 1 && stop == out.input.size()) {
                    tail = a ? e.afterB : e.afterA;
                    tailAt = e.at;
                }
                std::fill(out.decided.begin() + long(o), out.decided.begin() + long(stop), true);
                if (whole && stop < out.input.size())
                    for (size_t i = stop; i < std::min(stop + unit, out.input.size()); ++i) out.input[i] = 0;
                if (resizable)
                    while (out.input.size() > unit && std::all_of(out.input.end() - long(unit), out.input.end(), [](uint8_t v) { return v == 0; })) {
                        out.input.resize(out.input.size() - unit);
                        out.decided.resize(out.input.size());
                    }
                patched = true;
            }
        }
        if (patched) continue;

        // Plus rien à apprendre du contenu : la longueur, peut-être.
        Bytes longer = out.input;
        const size_t length = lengthOf(out.input);
        if (resizable) {
            longer.push_back('A');
            longer.resize(out.input.size() + unit);
        } else if (length) longer[length - 1] = 0;
        else break;
        const size_t changed = lengthOf(longer);
        const Trace beside = comparer.trace(longer);
        size_t wanted = 0;
        const size_t n = commonEvents(now, beside);
        for (size_t k = 0; k < n && !wanted; ++k) {
            const Event &e = now.events[k], &f = beside.events[k];
            if (e.call || e.vector || e.a.size() > 8) continue;
            const bool a = e.a != f.a, b = e.b != f.b;
            if (a == b) continue;
            const Bytes &x = a ? e.a : e.b, &y = a ? f.a : f.b, &expected = a ? e.b : e.a;
            // Comptée en caractères ou, pour un texte large, en octets.
            size_t scale = 0;
            for (const size_t factor : {size_t(1), unit})
                if (!scale && number(toBytes(number(y) - number(x), x.size())) == number(toBytes((changed - length) * factor, x.size()))) scale = factor;
            if (!scale) continue;
            const uint64_t shift = number(x) - length * scale; // son zéro compris, par exemple
            if (shift > 8 || number(expected) < shift || (number(expected) - shift) % scale) continue;
            const uint64_t l = (number(expected) - shift) / scale;
            if (!l || l * unit > kLongest || l == length) continue;
            wanted = static_cast<size_t>(l);
            LabComparison c;
            c.at = e.at;
            c.value = toBytes(length, 8);
            c.expected = toBytes(l, 8);
            c.length = true;
            record(std::move(c));
        }
        // std::string::compare : seul le début commun est comparé, puis les longueurs sont soustraites. Le texte attendu
        // continue peut-être ; on ne le croit que si le résultat change.
        if (!wanted && resizable && !tail.empty() && out.input.size() + tail.size() <= kLongest) {
            Bytes whole = out.input;
            whole.insert(whole.end(), tail.begin(), tail.end());
            const Trace t = comparer.trace(whole);
            if (t.outcome.end != now.outcome.end || t.outcome.result != now.outcome.result) {
                for (auto& c : out.list)
                    if (c.at == tailAt && c.offset && *c.offset + c.expected.size() == out.input.size()) c.expected.insert(c.expected.end(), tail.begin(), tail.end());
                out.input = std::move(whole);
                out.decided.resize(out.input.size(), true);
                out.after = t.outcome;
            }
            break;
        }
        if (!wanted || !resizable || std::find(lengths.begin(), lengths.end(), wanted) != lengths.end()) break;
        lengths.push_back(wanted);
        // Octets ajoutés tous différents : ils se reconnaissent mieux dans une valeur comparée.
        for (size_t i = out.input.size() / unit; i < wanted; ++i) {
            out.input.push_back(static_cast<uint8_t>('A' + i % 26));
            out.input.resize((i + 1) * unit);
        }
        out.input.resize(wanted * unit);
        out.decided.resize(wanted * unit);
    }

    // Boucle qui compare un caractère à la fois : une seule ligne.
    std::vector<LabComparison> merged;
    for (auto& c : out.list) {
        auto* last = merged.empty() ? nullptr : &merged.back();
        if (last && !c.call && !last->call && c.offset && last->offset && c.at == last->at && *c.offset == *last->offset + last->value.size() && c.value.size() == 1) {
            last->value.push_back(c.value[0]);
            last->expected.push_back(c.expected[0]);
        } else {
            merged.push_back(std::move(c));
        }
    }
    out.list = std::move(merged);
    out.resultChanged = out.after.end != out.before.end || out.after.result != out.before.result || (out.after.end == LabEnd::Returned && out.after.pc != out.before.pc);
    return out;
}

std::optional<LabComparisons> labCompare(Lab& lab, const LabCompareSetup& setup, const LabProgress& progress)
{
    auto alone = compareIn(lab, setup, setup.begin, setup.end, progress);
    const bool enough = alone && alone->resultChanged && std::count(alone->decided.begin(), alone->decided.end(), false) == 0;
    if (enough || setup.moduleBegin >= setup.moduleEnd || (progress && !progress(0.5))) return alone;
    // La comparaison se fait peut-être dans une fonction appelée : les suivre toutes, dans le même module.
    auto deep = compareIn(lab, setup, setup.moduleBegin, setup.moduleEnd, progress);
    if (!deep) return progress && !progress(0.9) ? std::nullopt : alone;
    auto found = [](const LabComparisons& c) { return std::count(c.decided.begin(), c.decided.end(), true); };
    return !alone || (deep->resultChanged && !alone->resultChanged) || found(*deep) > found(*alone) || (alone->list.empty() && !deep->list.empty()) ? deep : alone;
}

std::optional<LabString> labFindString(const Lab& lab, const CpuRegisters& r, uint64_t address)
{
    const size_t word = lab.is64() ? 8 : 4;
    auto pointer = [&](uint64_t a) {
        uint64_t v = 0;
        return lab.read(a, &v, word) ? v : 0;
    };
    // 'n' caractères suivis d'un zéro, sans zéro parmi eux ni caractère de contrôle.
    auto characters = [&](uint64_t data, uint64_t n, size_t unit) -> std::optional<Bytes> {
        if (!data || !n || n * unit > kLongest) return std::nullopt;
        Bytes b((static_cast<size_t>(n) + 1) * unit);
        if (!lab.read(data, b.data(), b.size())) return std::nullopt;
        for (size_t i = 0; i <= n; ++i) {
            const unsigned c = b[i * unit] | (unit == 2 ? b[i * unit + 1] << 8 : 0);
            if (i == n ? c != 0 : c < 0x20 && c != '\t' && c != '\n' && c != '\r') return std::nullopt;
        }
        b.resize(static_cast<size_t>(n) * unit);
        return b;
    };
    LabString s;
    auto add = [&](uint64_t field, size_t n) {
        if (std::any_of(s.refs.begin(), s.refs.end(), [&](const LabStringRef& x) { return x.pointer == field; })) return;
        s.refs.push_back({field, field + word, s.unit == 1 && s.data == field + 2 * word ? 15 : n});
    };
    // L'objet : {pointeur, taille} pour std::string, {partage, pointeur, taille} pour QString.
    if (const uint64_t p = pointer(address), n = pointer(address + word); auto b = characters(p, n, 1)) {
        s = {p, std::move(*b), 1, {}};
        add(address, static_cast<size_t>(n));
    } else if (const uint64_t q = pointer(address + word), m = pointer(address + 2 * word); auto w = characters(q, m, 2)) {
        s = {q, std::move(*w), 2, {}};
        add(address + word, static_cast<size_t>(m));
    }
    // Ses copies, ou l'objet si l'adresse est celle des caractères.
    auto scan = [&](uint64_t from, size_t bytes) {
        Bytes area(bytes);
        while (area.size() >= 2 * word && !lab.read(from, area.data(), area.size())) area.resize(area.size() / 2);
        for (size_t i = 0; i + 2 * word <= area.size(); i += word) {
            uint64_t p = 0, n = 0;
            std::memcpy(&p, area.data() + i, word);
            std::memcpy(&n, area.data() + i + word, word);
            if (p != (s.data ? s.data : address)) continue;
            // Un octet par caractère d'abord : un texte UTF-16 latin y échoue sûrement, par ses zéros ; l'inverse peut réussir
            // par hasard. Un QString est précédé de son bloc de partage : nul, ou juste avant les caractères.
            const uint64_t shared = i >= word ? pointer(from + i - word) : 1;
            if (!s.data)
                for (const size_t unit : {size_t(1), size_t(2)})
                    if (unit == 1 || !shared || (p > shared && p - shared <= 64))
                        if (auto b = s.data ? std::nullopt : characters(p, n, unit)) s = {p, std::move(*b), unit, {}};
            if (s.data && n * s.unit == s.bytes.size()) add(from + i, static_cast<size_t>(n));
        }
    };
    scan(r.rsp & ~static_cast<uint64_t>(word - 1), 0x2000);
    for (uint8_t f = 0; f < (lab.is64() ? 16 : 8); ++f)
        if (const uint64_t v = registerValue(r, f); f != 7 && v % word == 0) scan(v, 0x80);
    if (s.refs.empty()) return std::nullopt;
    return s;
}

std::vector<uint8_t> labNarrow(const std::vector<uint8_t>& bytes, size_t unit)
{
    if (unit != 2 || bytes.size() % 2) return bytes;
    std::u16string s;
    for (size_t i = 0; i < bytes.size(); i += 2) {
        s += static_cast<char16_t>(bytes[i] | bytes[i + 1] << 8);
        if (s.back() < 0x20) return bytes;
    }
    const std::string out = utf16ToUtf8(s.data(), s.size());
    return {out.begin(), out.end()};
}

} // namespace cm
