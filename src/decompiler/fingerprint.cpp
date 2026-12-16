#include "fingerprint.h"

#include "sleightable.h"

#include <algorithm>
#include <cstring>
#include <sstream>

using namespace ghidra;
using std::string;
using std::vector;

// Ghidra garde privées les tables que son débogueur d'instructions consulte en Java. L'instanciation explicite d'un
// modèle a le droit de nommer un membre privé : la copie de Ghidra reste ainsi identique à l'originale.
namespace {
template <class Tag, typename Tag::type Member> struct Open {
    friend typename Tag::type open(Tag) { return Member; }
};
#define OPEN_MEMBER(Tag, Class, Type, Member)  \
    struct Tag {                               \
        using type = Type Class::*;            \
        friend type open(Tag);                 \
    };                                         \
    template struct Open<Tag, &Class::Member>;

using Choices = vector<std::pair<DisjointPattern*, Constructor*>>;
using Branches = vector<DecisionNode*>;
using Pieces = vector<string>;
OPEN_MEMBER(NodeChoices, DecisionNode, Choices, list)
OPEN_MEMBER(NodeChildren, DecisionNode, Branches, children)
OPEN_MEMBER(NodeOnContext, DecisionNode, bool, contextdecision)
OPEN_MEMBER(NodeStart, DecisionNode, int4, startbit)
OPEN_MEMBER(NodeSize, DecisionNode, int4, bitsize)
OPEN_MEMBER(TableTree, SubtableSymbol, DecisionNode*, decisiontree)
OPEN_MEMBER(ConstructorPieces, Constructor, Pieces, printpiece)
OPEN_MEMBER(ConstructorSpace, Constructor, int4, firstwhitespace)
OPEN_MEMBER(ConstructorThrough, Constructor, int4, flowthruindex)
OPEN_MEMBER(FieldBitStart, TokenField, int4, bitstart)
OPEN_MEMBER(FieldBitEnd, TokenField, int4, bitend)
OPEN_MEMBER(FieldByteStart, TokenField, int4, bytestart)
OPEN_MEMBER(FieldByteEnd, TokenField, int4, byteend)
OPEN_MEMBER(OperandIndex, OperandValue, int4, index)
OPEN_MEMBER(OperandOwner, OperandValue, Constructor*, ct)
#undef OPEN_MEMBER

constexpr uint32_t kHidden = 0xfeeddead; // valeur présente mais passée sous silence
constexpr uint32_t mixScalar(uint32_t v) { return (v + 1234567u) * 67999u; }

struct Mask {
    std::array<uint8_t, 16> bits{};
    void add(int at, uint32_t word) // mot lu dans l'ordre des octets
    {
        for (int i = 0; i < 4; ++i)
            if (at + i >= 0 && at + i < 16) bits[static_cast<size_t>(at + i)] |= static_cast<uint8_t>(word >> (24 - 8 * i));
    }
    void set(int at, uint8_t b)
    {
        if (at >= 0 && at < 16) bits[static_cast<size_t>(at)] |= b;
    }
    bool empty() const
    {
        return std::all_of(bits.begin(), bits.end(), [](uint8_t b) { return !b; });
    }
};

struct Walker : ParserWalker {
    Walker(const ParserContext* c, ConstructState* s) : ParserWalker(c)
    {
        depth = 0;
        point = s;
    }
};

bool isOperand(const string& piece) { return !piece.empty() && piece[0] == '\n'; }
int operandOf(const string& piece) { return piece[1] - 'A'; }
} // namespace

struct Fingerprinter::Private : TableSleigh {
    ContextInternal context;
    std::unique_ptr<ContextCache> cache;
    std::unique_ptr<ParserContext> parser;
    AddrSpace* registers = nullptr;
    ConstructState* top = nullptr;
    // Instruction en cours.
    Mask all;
    vector<std::pair<const string*, Mask>> groups; // bits examinés pour chaque opérande de la racine
    vector<FixedHandle*> settled;                  // valeurs que l'affichage ne change plus en adresses

    explicit Private(int bits) : TableSleigh(bits)
    {
        reset(nullptr, &context);
        DocumentStorage none;
        initialize(none);
        setDefaults(context);
        cache = std::make_unique<ContextCache>(&context);
        parser = std::make_unique<ParserContext>(cache.get(), this);
        parser->initialize(getConstantSpace());
        registers = getSpaceByName("register");
    }

    static ConstructState* child(const ConstructState* s, int i)
    {
        return s && s->ct && i >= 0 && i < s->ct->getNumOperands() ? s->resolve[i] : nullptr;
    }

    // DecisionNode::resolve, en retenant les bits examinés.
    Constructor* choose(const DecisionNode* node, ParserWalker& w, Mask* group)
    {
        const int at = static_cast<int>(w.getOffset(-1));
        auto seen = [&](int offset, uint32_t word) {
            all.add(offset, word);
            if (group) group->add(offset, word);
        };
        while (const int4 size = node->*open(NodeSize())) {
            const int4 start = node->*open(NodeStart());
            uintm value;
            if (node->*open(NodeOnContext())) {
                value = w.getContextBits(start, size);
            } else {
                value = w.getInstructionBits(start, size);
                seen(at, (~uint32_t(0) << (32 - size)) >> start);
            }
            node = (node->*open(NodeChildren())).at(value);
        }
        for (const auto& [pattern, constructor] : node->*open(NodeChoices())) {
            if (!pattern->isMatch(w)) continue;
            for (int4 i = 0; i < pattern->getLength(false); i += 4) seen(at + i, pattern->getMask(i * 8, 32, false));
            return constructor;
        }
        throw BadDataError("Unable to resolve constructor");
    }

    static void clear(FixedHandle& h) { h = FixedHandle{}; } // sans quoi un opérande sans valeur garderait la précédente

    // Sleigh::resolve, même parcours.
    void parse(uint64_t address, std::span<const uint8_t, 16> bytes)
    {
        ParserContext& pos = *parser;
        pos.setAddr(Address(getDefaultCodeSpace(), address));
        std::copy(bytes.begin(), bytes.end(), pos.getBuffer());
        all = {};
        groups.clear();
        settled.clear();
        ParserWalkerChange w(&pos);
        pos.deallocateState(w);
        pos.setDelaySlot(0);
        w.setOffset(0);
        pos.clearCommits();
        pos.loadContext();
        top = w.getPoint();
        clear(top->hand);
        Constructor* ct = choose(root->*open(TableTree()), w, nullptr);
        w.setConstructor(ct);
        ct->applyContext(w);
        int depth = 0;
        while (w.isState()) {
            ct = w.getConstructor();
            int4 operand = w.getOperand();
            const int4 count = ct->getNumOperands();
            for (; operand < count; ++operand) {
                OperandSymbol* sym = ct->getOperand(operand);
                const uint4 offset = w.getOffset(sym->getOffsetBase()) + sym->getRelativeOffset();
                pos.allocateOperand(operand, w);
                clear(w.getParentHandle());
                w.setOffset(offset);
                if (TripleSymbol* symbol = sym->getDefiningSymbol()) {
                    if (depth == 0) groups.emplace_back(&sym->getName(), Mask{});
                    if (symbol->getType() == SleighSymbol::subtable_symbol) {
                        Constructor* sub = choose(static_cast<SubtableSymbol*>(symbol)->*open(TableTree()), w, &groups.back().second);
                        w.setConstructor(sub);
                        sub->applyContext(w);
                        ++depth;
                        break;
                    }
                    symbol->resolve(w); // refuse les codes sans registre
                }
                w.setCurrentLength(sym->getMinimumLength());
                w.popOperand();
            }
            if (operand >= count) {
                w.calcCurrentLength(ct->getMinimumLength(), count);
                w.popOperand();
                --depth;
            }
        }
        pos.setNaddr(pos.getAddr() + pos.getLength());
        pos.setParserState(ParserContext::disassembly);
        resolveHandles(pos);
    }

    // ---- bits de l'instruction qui portent la valeur d'un opérande
    void operandBits(const ConstructState* s, const OperandSymbol* sym, Mask& m)
    {
        const PatternExpression* value = nullptr;
        const ConstructState* sub = child(s, sym->getIndex());
        if (const TripleSymbol* symbol = sym->getDefiningSymbol()) {
            if (symbol->getType() == SleighSymbol::subtable_symbol) tableBits(sub, m);
            else value = symbol->getPatternExpression();
        } else {
            value = sym->getDefiningExpression();
        }
        if (sym->getOffsetBase() < 0) valueBits(s, value, static_cast<int>(s->offset + sym->getRelativeOffset()), m);
        else if (sub) valueBits(sub, value, static_cast<int>(sub->offset), m);
    }
    void tableBits(const ConstructState* s, Mask& m)
    {
        if (!s || !s->ct) return;
        for (const string& piece : s->ct->*open(ConstructorPieces()))
            if (isOperand(piece)) operandBits(s, s->ct->getOperand(operandOf(piece)), m);
    }
    void valueBits(const ConstructState* s, const PatternExpression* e, int at, Mask& m)
    {
        if (!e) return;
        if (const auto* unary = dynamic_cast<const UnaryExpression*>(e)) return valueBits(s, unary->getUnary(), at, m);
        if (const auto* binary = dynamic_cast<const BinaryExpression*>(e)) {
            valueBits(s, binary->getLeft(), at, m);
            return valueBits(s, binary->getRight(), at, m);
        }
        if (const auto* operand = dynamic_cast<const OperandValue*>(e)) {
            if (s && s->ct) operandBits(s, (operand->*open(OperandOwner()))->getOperand(operand->*open(OperandIndex())), m);
            return;
        }
        const auto* field = dynamic_cast<const TokenField*>(e);
        if (!field) return;
        const int from = field->*open(FieldByteStart()), to = field->*open(FieldByteEnd());
        for (int i = from; i <= to; ++i) {
            const int first = i == from ? field->*open(FieldBitStart()) % 8 : 0, last = i == to ? field->*open(FieldBitEnd()) % 8 : 7;
            m.set(at + i, static_cast<uint8_t>((0xff >> (7 - last + first)) << first));
        }
    }

    // ---- valeurs affichées par un opérande, dans l'ordre ; rend le nombre d'éléments affichés, texte compris
    size_t shown(ConstructState* s, const OperandSymbol* sym, vector<FixedHandle*>& out)
    {
        ConstructState* sub = child(s, sym->getIndex());
        if (!sub) return 0;
        const TripleSymbol* symbol = sym->getDefiningSymbol();
        if (symbol && symbol->getType() == SleighSymbol::subtable_symbol) return shownBy(sub, out);
        if (symbol && symbol->getType() == SleighSymbol::name_symbol) {
            std::ostringstream text;
            Walker w(parser.get(), sub);
            symbol->print(text, w);
            return text.str().size();
        }
        if (!symbol && sub->hand.offset_size == 0) sub->hand.offset_size = static_cast<uint4>(sub->length);
        out.push_back(&sub->hand);
        return 1;
    }
    size_t shownBy(ConstructState* s, vector<FixedHandle*>& out)
    {
        size_t count = 0, operands = 0;
        FixedHandle* only = nullptr;
        int index = -1;
        for (const string& piece : s->ct->*open(ConstructorPieces())) {
            if (!isOperand(piece)) {
                count += piece.size();
                continue;
            }
            const size_t before = out.size();
            const size_t added = shown(s, s->ct->getOperand(operandOf(piece)), out);
            count += added;
            if (added && ++operands == 1) {
                only = out.size() == before + 1 ? out.back() : nullptr;
                index = operandOf(piece);
            }
        }
        // Constante que son constructeur exporte comme une adresse : « [0x412284] ».
        const ConstructTpl* tpl = s->ct->getTempl();
        const HandleTpl* result = tpl ? tpl->getResult() : nullptr;
        if (operands == 1 && only && result && only->space && std::find(settled.begin(), settled.end(), only) == settled.end()) {
            const ConstTpl& offset = result->getPtrOffset();
            const bool constant = only->space->getType() == IPTR_CONSTANT;
            const bool temporary = result->getSpace().getType() == ConstTpl::spaceid && result->getSpace().isUniqueSpace();
            if (constant && !temporary && offset.getType() == ConstTpl::handle && offset.getHandleIndex() == index) {
                const Walker w(parser.get(), s);
                only->space = result->getSpace().fixSpace(w);
                only->size = static_cast<uint4>(result->getSize().fix(w));
            } else {
                settled.push_back(only);
            }
        }
        return count;
    }

    static int64_t extended(uint64_t v, int bytes)
    {
        if (bytes >= 8 || bytes <= 0) return static_cast<int64_t>(v);
        const int shift = 64 - 8 * bytes;
        return static_cast<int64_t>(v << shift) >> shift;
    }

    void operand(ConstructState* s, int index, int rank, uint64_t at, const Mask& bits, const IsAddress& isAddress, InstructionPrint& out)
    {
        const OperandSymbol* sym = s->ct->getOperand(index);
        vector<FixedHandle*> values;
        shown(s, sym, values);
        uint32_t full = static_cast<uint32_t>(rank + 1) * 7777u, specific = full;
        auto addRegister = [&](AddrSpace* space, uint64_t offset, uint4 size) {
            if (getExactRegisterName(space, offset, static_cast<int4>(size)).empty()) return;
            const uint32_t v = (static_cast<uint32_t>(offset) + 7654321u) * 98777u;
            full += v;
            specific += v;
        };
        const FixedHandle* whole = child(s, index) ? &child(s, index)->hand : nullptr;
        const bool alone = whole && whole->space && !whole->offset_space && whole->space->getType() == IPTR_CONSTANT;
        for (const FixedHandle* h : values) {
            if (!h->space) continue;
            if (h->space == registers) {
                addRegister(h->space, h->offset_offset, h->size);
            } else if (h->space->getType() == IPTR_CONSTANT) {
                const int size = static_cast<int>(h->size ? h->size : h->offset_size ? h->offset_size : getDefaultCodeSpace()->getAddrSize());
                int64_t value = extended(h->offset_offset, size);
                uint64_t from = 0, to = 16;
                while (from < 16 && !bits.bits[from]) ++from;
                while (to > from && !bits.bits[to - 1]) --to;
                if ((from < to && isAddress(at + from, at + to, alone ? value : 0)) || (!alone && (value >= 256 || value <= -256))) value = static_cast<int32_t>(kHidden);
                else ++out.constants;
                specific += mixScalar(static_cast<uint32_t>(value));
                full += kHidden;
            } else if (h->space == getDefaultCodeSpace()) {
                if (!h->offset_space) {
                    specific += mixScalar(kHidden);
                    full += kHidden;
                } else if (h->offset_space == registers) {
                    addRegister(h->offset_space, h->offset_offset, h->offset_size);
                }
            }
        }
        out.full[static_cast<size_t>(rank)] = full;
        out.specific[static_cast<size_t>(rank)] = specific;
    }

    void print(uint64_t at, std::span<const uint8_t, 16> bytes, const IsAddress& isAddress, InstructionPrint& out)
    {
        out = {};
        out.length = static_cast<uint8_t>(parser->getLength());
        ConstructState* s = top;
        for (int4 i; s && s->ct && (i = s->ct->*open(ConstructorThrough())) >= 0;) s = child(s, i);
        if (!s || !s->ct) throw BadDataError("No constructor");
        Mask code = all;
        const int4 space = s->ct->*open(ConstructorSpace());
        const Pieces& pieces = s->ct->*open(ConstructorPieces());
        int rank = 0;
        for (size_t i = static_cast<size_t>(space) + 1; space >= 0 && i < pieces.size() && rank < static_cast<int>(out.full.size()); ++i) {
            if (!isOperand(pieces[i])) continue;
            const int index = operandOf(pieces[i]);
            const OperandSymbol* sym = s->ct->getOperand(index);
            Mask bits;
            operandBits(s, sym, bits);
            if (bits.empty()) // valeur que seul le choix de l'instruction désigne
                for (const auto& [name, group] : groups)
                    if (*name == sym->getName()) bits = group;
            for (size_t k = 0; k < code.bits.size(); ++k) code.bits[k] &= static_cast<uint8_t>(~bits.bits[k]);
            operand(s, index, rank++, at, bits, isAddress, out);
        }
        out.operands = static_cast<uint8_t>(rank);
        for (size_t k = 0; k < out.length && k < 16; ++k) out.code[k] = bytes[k] & code.bits[k];
    }
};

Fingerprinter::Fingerprinter(int bits) : d(std::make_unique<Private>(bits)) {}
Fingerprinter::~Fingerprinter() = default;

bool Fingerprinter::instruction(uint64_t at, std::span<const uint8_t, 16> bytes, const IsAddress& isAddress, InstructionPrint& out)
{
    try {
        d->parse(at, bytes);
        d->print(at, bytes, isAddress, out);
        return out.length > 0 && out.length <= 16;
    } catch (const LowlevelError&) { // octets qui ne sont pas une instruction
        return false;
    }
}

// ------------------------------------------------------------------ fonction
namespace {
// Instructions de remplissage du x86, jamais comptées (X86InstructionSkipper).
bool isPadding(std::span<const uint8_t> b)
{
    static const vector<vector<uint8_t>> patterns = {
        {0x90}, {0x8b, 0xc0}, {0x8b, 0xc9}, {0x8b, 0xd2}, {0x8b, 0xdb}, {0x8b, 0xe4}, {0x8b, 0xed}, {0x8b, 0xf6}, {0x8b, 0xff},
        {0x66, 0x90}, {0x0f, 0x1f, 0x00}, {0x0f, 0x1f, 0x40, 0x00}, {0x0f, 0x1f, 0x44, 0x00, 0x00}, {0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00},
        {0x0f, 0x1f, 0x80, 0, 0, 0, 0}, {0x0f, 0x1f, 0x84, 0x00, 0, 0, 0, 0}, {0x66, 0x0f, 0x1f, 0x84, 0x00, 0, 0, 0, 0}};
    return std::any_of(patterns.begin(), patterns.end(), [&](const auto& p) { return std::equal(p.begin(), p.end(), b.begin(), b.end()); });
}

void digest(uint64_t& h, uint8_t b) { h = (h ^ b) * 0x100000001b3; } // FNV-1a
void digest(uint64_t& h, uint32_t v)
{
    for (int shift = 24; shift >= 0; shift -= 8) digest(h, static_cast<uint8_t>(v >> shift));
}
} // namespace

void FunctionHasher::add(const InstructionPrint& i, std::span<const uint8_t> bytes, bool call)
{
    ++seen_;
    if (units_ >= kLongest || isPadding(bytes)) return;
    ++units_;
    calls_ += call;
    constants_ += i.constants;
    for (size_t k = 0; k < i.operands; ++k) {
        digest(full_, i.full[k]);
        digest(specific_, i.specific[k]);
    }
    for (size_t k = 0; k < i.length; ++k) {
        digest(full_, i.code[k]);
        digest(specific_, i.code[k]);
    }
}

FunctionPrint FunctionHasher::result() const
{
    constexpr int kShortest = 4;
    if (units_ < kShortest || seen_ < kShortest) return {};
    return {static_cast<uint16_t>(units_ - calls_), static_cast<uint8_t>(std::min(constants_, 127)), full_, specific_};
}
