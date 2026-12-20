#include "decompilerprocess.h"

// Ghidra d'abord : ses en-têtes attendent un espace de noms sans les macros de Qt.
#include "dynamic.hh"
#include "expression.hh"
#include "flow.hh"
#include "funcdata.hh"
#include "grammar.hh"
#include "inject_sleigh.hh"
#include "printc.hh"
#include "sleigh_arch.hh"
#include "sleightable.h"

#include "engineio.h"
#include "emulator.h"
#include "functionid.h"

#include <QByteArray>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QXmlStreamReader>

#include <algorithm>
#include <cstring>
#include <memory>

#undef emit // mot-clé de Qt, nom courant chez Ghidra

using namespace ghidra;
using std::string;
using std::vector;

namespace {
constexpr uint64_t kPage = 4096;
constexpr int kTypeDepth = 4; // structures désignées par des pointeurs : au-delà, le type reste un nom

struct Invalid { // déclaration C refusée
    QString error;
};

// ------------------------------------------------------------------ mémoire du programme
class LiveImage : public LoadImage {
public:
    LiveImage() : LoadImage("memory") {}
    string getArchType() const override { return "memory"; }
    void adjustVma(long) override {}
    void loadFill(uint1* out, int4 size, const Address& addr) override
    {
        for (int4 i = 0; i < size; ++i) {
            const uint64_t at = addr.getOffset() + static_cast<uint64_t>(i);
            const QByteArray& page = pageOf(at / kPage);
            if (page.isEmpty()) {
                if (i == 0) throw DataUnavailError("Unable to load bytes at 0x" + QByteArray::number(static_cast<qulonglong>(at), 16).toStdString());
                out[i] = 0; // instruction ou donnée au bord d'une zone : la suite est vide
            } else {
                out[i] = static_cast<uint1>(page[static_cast<qsizetype>(at % kPage)]);
            }
        }
    }

private:
    const QByteArray& pageOf(uint64_t index)
    {
        auto it = pages_.find(index);
        if (it == pages_.end()) {
            const QJsonObject a = askDebugger({{"need", "bytes"}, {"at", jsonNumber(index * kPage)}, {"size", jsonNumber(kPage)}});
            QByteArray bytes = QByteArray::fromBase64(a.value("bytes").toString().toLatin1());
            if (bytes.size() != static_cast<qsizetype>(kPage)) bytes.clear();
            it = pages_.insert(index, bytes);
        }
        return *it;
    }
    QHash<uint64_t, QByteArray> pages_;
};

// ------------------------------------------------------------------ jeu d'instructions
// Saut vers une autre fonction (appel terminal) : « call ; ret », sans quoi le corps de la cible serait recopié dans
// la fonction. Les cibles ne sont connues qu'en suivant le code, d'où cette traduction au vol.
class LiveSleigh : public TableSleigh {
public:
    using TableSleigh::TableSleigh;

    int4 oneInstruction(PcodeEmit& emit, const Address& at) const override
    {
        if (!otherFunction) return Sleigh::oneInstruction(emit, at);
        if (at != entry && otherFunction(at)) { // la précédente continue dans la fonction suivante
            leave(emit, at, VarnodeData{at.getSpace(), at.getOffset(), 1});
            return instructionLength(at);
        }
        Ops ops;
        const int4 length = Sleigh::oneInstruction(ops, at);
        if (!ops.list.empty()) {
            const Op& last = ops.list.back();
            const bool branch = last.code == CPUI_BRANCH || last.code == CPUI_CBRANCH;
            if (branch && last.in[0].space->getType() == IPTR_PROCESSOR) {
                const Address target = last.in[0].getAddr();
                if (target != entry && otherFunction(target)) {
                    const Op jump = last;
                    ops.list.pop_back();
                    for (Op& o : ops.list) o.emit(emit);
                    if (jump.code == CPUI_CBRANCH) { // condition fausse : on saute par-dessus l'appel et le retour
                        VarnodeData no{getUniqueSpace(), 0x1fffff00, 1};
                        VarnodeData condition = jump.in[1];
                        emit.dump(at, CPUI_BOOL_NEGATE, &no, &condition, 1);
                        VarnodeData skip[2] = {{getConstantSpace(), 3, 4}, no};
                        emit.dump(at, CPUI_CBRANCH, nullptr, skip, 2);
                    }
                    leave(emit, at, jump.in[0]);
                    return length;
                }
            }
        }
        // « jmp [adresse fixe] » : relais vers une fonction importée, jamais un switch.
        const bool relay = !ops.list.empty() && ops.list.back().code == CPUI_BRANCHIND && ops.list.back().in[0].space->getType() == IPTR_PROCESSOR &&
                           ops.list.back().in[0].space == at.getSpace();
        if (relay) ops.list.back().code = CPUI_CALLIND;
        for (Op& o : ops.list) o.emit(emit);
        if (relay) finish(emit, at);
        return length;
    }

    mutable std::function<bool(const Address&)> otherFunction;
    mutable Address entry;

private:
    struct Op {
        Address at;
        OpCode code;
        bool hasOut;
        VarnodeData out;
        vector<VarnodeData> in;
        void emit(PcodeEmit& to) { to.dump(at, code, hasOut ? &out : nullptr, in.data(), static_cast<int4>(in.size())); }
    };
    struct Ops : PcodeEmit {
        vector<Op> list;
        void dump(const Address& at, OpCode code, VarnodeData* out, VarnodeData* in, int4 n) override
        {
            list.push_back({at, code, out != nullptr, out ? *out : VarnodeData{}, vector<VarnodeData>(in, in + n)});
        }
    };
    void leave(PcodeEmit& emit, const Address& at, VarnodeData target) const
    {
        emit.dump(at, CPUI_CALL, nullptr, &target, 1);
        finish(emit, at);
    }
    void finish(PcodeEmit& emit, const Address& at) const
    {
        VarnodeData zero{getConstantSpace(), 0, 4};
        emit.dump(at, CPUI_RETURN, nullptr, &zero, 1);
    }
};

// ------------------------------------------------------------------ symboles
class LiveArchitecture;

class LiveScope : public ScopeInternal {
public:
    LiveScope(Architecture* g, LiveArchitecture& arch) : ScopeInternal(0, "", g), arch_(arch) {}

    MapEntry* findAddr(const Address& a, const Address& use) const override
    {
        MapEntry* e = ScopeInternal::findAddr(a, use);
        return e || !query(a) ? e : ScopeInternal::findAddr(a, use);
    }
    MapEntry* findContainer(const Address& a, int4 size, const Address& use) const override
    {
        MapEntry* e = ScopeInternal::findContainer(a, size, use);
        return e || !query(a) ? e : ScopeInternal::findContainer(a, size, use);
    }
    MapEntry* findClosestFit(const Address& a, int4 size, const Address& use) const override
    {
        MapEntry* e = ScopeInternal::findClosestFit(a, size, use);
        return e || !query(a) ? e : ScopeInternal::findClosestFit(a, size, use);
    }
    Funcdata* findFunction(const Address& a) const override
    {
        Funcdata* f = ScopeInternal::findFunction(a);
        return f || !query(a) ? f : ScopeInternal::findFunction(a);
    }
    ExternRefSymbol* findExternalRef(const Address& a) const override
    {
        ExternRefSymbol* s = ScopeInternal::findExternalRef(a);
        return s || !query(a) ? s : ScopeInternal::findExternalRef(a);
    }
    string buildVariableName(const Address& a, const Address& pc, Datatype* ct, int4& index, uint4 flags) const override
    {
        const bool global = (flags & Varnode::persist) && !(flags & Varnode::unaffected) && a.getSpace() == glb->getDefaultDataSpace();
        if (!global) return ScopeInternal::buildVariableName(a, pc, ct, index, flags);
        return "DAT_" + QByteArray::number(static_cast<qulonglong>(a.getOffset()), 16).rightJustified(8, '0').toStdString();
    }
    bool isOtherFunction(const Address& a) const;
    QHash<QString, uint64_t> functions; // nom → adresse

private:
    bool query(const Address& a) const; // vrai si un symbole vient d'être ajouté
    LiveArchitecture& arch_;
    mutable QSet<uint64_t> asked_, parts_;
};

// x86 : SF != OF indique a < b, même si a - b déborde. RuleSborrow traite déjà le test
// signé contre zéro. Certains compilateurs isolent le bit de signe par un décalage logique.
class SignedDifference final : public Rule {
public:
    SignedDifference() : Rule("analysis", 0, "signeddifference") {}
    Rule* clone(const ActionGroupList& groups) const override { return groups.contains(getGroup()) ? new SignedDifference : nullptr; }
    void getOpList(vector<uint4>& ops) const override
    {
        for (auto code : {CPUI_INT_XOR, CPUI_BOOL_XOR, CPUI_INT_NOTEQUAL, CPUI_INT_EQUAL, CPUI_INT_OR, CPUI_BOOL_OR}) ops.push_back(code);
    }
    int4 applyOp(PcodeOp* op, Funcdata& data) override
    {
        const auto code = op->code();
        const bool combine = code == CPUI_INT_OR || code == CPUI_BOOL_OR;
        for (int i = 0; i < 2; ++i) {
            auto* left = producer(op->getIn(i));
            auto* right = producer(op->getIn(1 - i));
            if (!left || !right) continue;
            if (combine) {
                if (left->code() != CPUI_INT_SLESS || right->code() != CPUI_INT_EQUAL) continue;
                auto* a = left->getIn(0);
                auto* b = left->getIn(1);
                if ((a == right->getIn(0) && b == right->getIn(1)) || (a == right->getIn(1) && b == right->getIn(0)))
                    return replace(op, data, CPUI_INT_SLESSEQUAL, a, b);
                continue;
            }
            if (left->code() != CPUI_INT_SBORROW) continue;
            auto* a = left->getIn(0);
            auto* b = left->getIn(1);
            if (right->code() != CPUI_INT_RIGHT && right->code() != CPUI_INT_SLESS) continue;
            auto* diff = right->getIn(0);
            if (diff->getSize() != a->getSize() || !diff->isWritten()) continue;
            if (right->code() == CPUI_INT_RIGHT) {
                if (!right->getIn(1)->constantMatch(8 * diff->getSize() - 1)) continue;
            } else if (!right->getIn(1)->constantMatch(0)) continue;
            auto* sub = diff->getDef();
            if (sub->code() == CPUI_INT_SUB) {
                if (sub->getIn(0) != a || sub->getIn(1) != b) continue;
            } else {
                if (sub->code() != CPUI_INT_ADD) continue;
                AddExpression expected, actual;
                expected.gatherTwoTermsSubtract(a, b);
                actual.gatherTwoTermsRoot(diff);
                if (!expected.isEquivalent(actual)) continue;
            }
            return code == CPUI_INT_EQUAL ? replace(op, data, CPUI_INT_SLESSEQUAL, b, a)
                                          : replace(op, data, CPUI_INT_SLESS, a, b);
        }
        return 0;
    }

private:
    // Seul le bit de poids faible compte pour un booléen ou pour le bit de signe isolé.
    static PcodeOp* producer(Varnode* value)
    {
        for (int i = 0; i < 5 && value->isWritten(); ++i) {
            auto* op = value->getDef();
            if (op->code() != CPUI_INT_ZEXT && op->code() != CPUI_COPY &&
                !(op->code() == CPUI_SUBPIECE && op->getIn(1)->constantMatch(0))) return op;
            value = op->getIn(0);
        }
        return nullptr;
    }
    static int4 replace(PcodeOp* op, Funcdata& data, OpCode code, Varnode* a, Varnode* b)
    {
        if (!a->isHeritageKnown() || !b->isHeritageKnown()) return 0;
        auto* cmp = op;
        if (op->getOut()->getSize() > 1) {
            cmp = data.newOp(2, op->getAddr());
            auto* flag = data.newUniqueOut(1, cmp);
            data.opSetOpcode(op, CPUI_INT_ZEXT);
            data.opSetAllInput(op, {flag});
        }
        data.opSetOpcode(cmp, code);
        data.opSetInput(cmp, a, 0);
        data.opSetInput(cmp, b, 1);
        if (cmp != op) data.opInsertBefore(cmp, op);
        return 1;
    }
};

class LiveArchitecture : public SleighArchitecture {
public:
    LiveArchitecture(int bits, bool windows) : SleighArchitecture("memory", "", &std::cerr), bits_(bits), windows_(windows) { init(); }

    void init()
    {
        DocumentStorage store;
        extra_pool_rules.push_back(new SignedDifference);
        SleighArchitecture::init(store);
        readonlypropagate = true; // les adresses des tables d'importation en lecture seule deviennent des noms
        print->setMaxLineSize(110);
        if (auto* c = dynamic_cast<PrintC*>(print)) c->setInplaceOps(true);
    }

    string getDescription() const override { return archid; }
    LiveScope* scope() { return scope_; }
    const LiveSleigh* sleigh() const { return sleigh_; }
    int pointerSize() const { return bits_ / 8; }
    bool windows() const { return windows_; }

    Datatype* typeOf(const QString& text) { return parseType(text, 0); }
    void setPrototype(Funcdata* fd, const QJsonObject& proto);
    string textOf(const Datatype* t) const;
    // Déclarations C de l'utilisateur ; les erreurs sont des phrases codées : « code|détail » (decompilertool.cpp).
    struct Mistake {
        QString error;
        int line = 0;
    };
    std::optional<Mistake> declare(const QString& source);
    const vector<Datatype*>& declared() const { return declared_; }
    Datatype* readType(const QString& text);               // « Joueur * » ; lève Invalid
    PrototypePieces readPrototype(const QString& text);    // « int f(char *s, ...) » ; lève Invalid
    QString prototypeText(const Funcdata* fd) const;
    QHash<QString, QString> prototypes; // déclarées par leur nom
    void nameFunction(const Address& a, string& name) const override
    {
        name = "FUN_" + QByteArray::number(static_cast<qulonglong>(a.getOffset()), 16).rightJustified(8, '0').toStdString();
    }
    void applyFixup(Funcdata* fd, const QString& name)
    {
        auto it = fixups_.constFind(name);
        if (it == fixups_.cend() && bits_ == 32) it = fixups_.constFind(QLatin1Char('_') + name); // nom du source, sans son « _ » de plus
        if (it == fixups_.cend()) return;
        const int4 id = pcodeinjectlib->getPayloadId(InjectPayload::CALLFIXUP_TYPE, it->toStdString());
        if (id >= 0) fd->getFuncProto().setInjectId(id);
    }

protected:
    void buildLoader(DocumentStorage&) override { loader = new LiveImage; }
    void resolveArchitecture() override { archid = bits_ == 64 ? "x86:LE:64:default" : "x86:LE:32:default"; }
    void modifySpaces(Translate*) override {} // lit la liste des langages, vide ici : rien à adapter pour le x86
    void buildSpecFile(DocumentStorage& store) override
    {
        add(store, bits_ == 64 ? "x86-64.pspec" : "x86.pspec");
        const QByteArray compiler = add(store, bits_ == 64 ? (windows_ ? "x86-64-win.cspec" : "x86-64-gcc.cspec") : (windows_ ? "x86win.cspec" : "x86gcc.cspec"));
        // Fonctions que la description du compilateur remplace (pile sondée, adresse courante…) : Ghidra les reconnaît
        // par leur nom du côté Java, donc ici aussi.
        QXmlStreamReader xml(compiler);
        QString fixup;
        while (!xml.atEnd()) {
            if (xml.readNext() != QXmlStreamReader::StartElement) continue;
            if (xml.name() == QLatin1String("callfixup")) fixup = xml.attributes().value("name").toString();
            else if (xml.name() == QLatin1String("target") && !fixup.isEmpty()) fixups_.insert(xml.attributes().value("name").toString(), fixup);
        }
    }
    Translate* buildTranslator(DocumentStorage&) override
    {
        // Les tables (une dizaine de milliers de motifs) ne se lisent qu'une fois par processus.
        static std::unique_ptr<LiveSleigh> kept[2];
        auto& sleigh = kept[bits_ == 64];
        if (!sleigh) sleigh = std::make_unique<LiveSleigh>(bits_);
        sleigh->reset(loader, context);
        sleigh->otherFunction = nullptr;
        sleigh_ = sleigh.get();
        return sleigh_;
    }
    Scope* buildDatabase(DocumentStorage&) override
    {
        symboltab = new Database(this, true);
        scope_ = new LiveScope(this, *this);
        symboltab->attachScope(scope_, nullptr);
        return scope_;
    }
    void buildCoreTypes(DocumentStorage&) override
    {
        const bool longIs8 = bits_ == 64 && !windows_;
        auto core = [&](const char* name, int4 size, type_metatype meta, bool chars = false) { types->setCoreType(name, size, meta, chars); };
        core("void", 1, TYPE_VOID);
        core("bool", 1, TYPE_BOOL);
        core("byte", 1, TYPE_UINT);
        core("ushort", 2, TYPE_UINT);
        core("uint", 4, TYPE_UINT);
        core(longIs8 ? "ulong" : "ulonglong", 8, TYPE_UINT);
        core("sbyte", 1, TYPE_INT);
        core("short", 2, TYPE_INT);
        core("int", 4, TYPE_INT);
        core(longIs8 ? "long" : "longlong", 8, TYPE_INT);
        core("float", 4, TYPE_FLOAT);
        core("double", 8, TYPE_FLOAT);
        core("float10", 10, TYPE_FLOAT);
        core("float16", 16, TYPE_FLOAT);
        core("undefined", 1, TYPE_UNKNOWN);
        core("undefined2", 2, TYPE_UNKNOWN);
        core("undefined4", 4, TYPE_UNKNOWN);
        core("undefined8", 8, TYPE_UNKNOWN);
        core("code", 1, TYPE_CODE);
        core("char", 1, TYPE_INT, true);
        core(windows_ ? "wchar_t" : "char16_t", 2, TYPE_INT, true);
        core(windows_ ? "char32_t" : "wchar_t", 4, TYPE_INT, true);
        types->cacheCoreTypes();
    }

private:
    static QByteArray add(DocumentStorage& store, const char* name)
    {
        QByteArray text = engineResource(name);
        // Windows 32 bits : un double s'aligne sur 8 dans une structure (dont les décalages sont donnés ici un à un),
        // mais sur 4 parmi les arguments ; Ghidra n'a qu'un réglage pour les deux.
        if (qstrcmp(name, "x86win.cspec") == 0) text.replace("<entry size=\"8\" alignment=\"8\" />", "<entry size=\"8\" alignment=\"4\" />");
        std::istringstream in(text.toStdString());
        store.registerTag(store.parseDocument(in)->getRoot());
        return text;
    }

    Datatype* unknown(int4 size) { return types->getBase(size, TYPE_UNKNOWN); }
    Datatype* pointerTo(Datatype* t) { return types->getTypePointer(pointerSize(), t, getDefaultDataSpace()->getWordSize()); }
    Datatype* decodeText(string xml)
    {
        // Ghidra écrit le type rendu par une fonction (retparam), mais le relirait comme un argument de plus ; il figure
        // aussi dans returnsym. Le dernier d'abord : il peut être dans un autre.
        static const string open = "<retparam", close = "</retparam>";
        for (size_t at = xml.rfind(open); at != string::npos; at = at ? xml.rfind(open, at - 1) : string::npos)
            if (const size_t end = xml.find(close, at); end != string::npos) xml.erase(at, end + close.size() - at);
        std::istringstream in(xml);
        XmlDecode decoder(this);
        decoder.ingestStream(in);
        return types->decodeType(decoder);
    }
    Datatype* basic(const QString& name);
    Datatype* named(const QString& name, int depth);
    struct Field {
        QString name;
        Datatype* type;
        int4 at;
        int4 first = 0, bits = 0;
    };
    Datatype* stub(const QString& name, bool isUnion);
    void defineRecord(Datatype* record, bool isUnion, int4 size, vector<Field> fields);
    Datatype* defineEnum(const QString& name, int4 size, const vector<std::pair<QString, qint64>>& values);
    QString normalized(const QString& text);
    void declareOne(const QString& text);
    void declareRecord(const QString& name, bool isUnion, const QString& body);
    void declareEnum(const QString& name, int4 size, const QString& body);
    int4 alignmentOf(const Datatype* t) const;
    Datatype* functionType(const QString& text, int depth);
    Datatype* parseType(const QString& text, int depth);

    int bits_;
    bool windows_;
    LiveScope* scope_ = nullptr;
    LiveSleigh* sleigh_ = nullptr;
    vector<Datatype*> declared_;         // dans l'ordre du texte de l'utilisateur
    QHash<QString, QString> fixups_;     // fonction → remplacement
    QHash<QString, Datatype*> named_;    // types nommés déjà demandés (nul : inconnu)
    QHash<QString, QJsonObject> answers_; // réponses gardées d'une profondeur à l'autre
};

// ------------------------------------------------------------------ types, écrits comme en C
Datatype* LiveArchitecture::basic(const QString& name)
{
    const int4 longSize = bits_ == 64 && !windows_ ? 8 : 4;
    QStringList words = name.split(QLatin1Char(' '), Qt::SkipEmptyParts);
    const bool isUnsigned = words.removeAll(QStringLiteral("unsigned")) > 0;
    const bool isSigned = words.removeAll(QStringLiteral("signed")) > 0;
    const qsizetype longs = words.removeAll(QStringLiteral("long"));
    const bool isShort = words.removeAll(QStringLiteral("short")) > 0;
    if ((longs || isShort || ((isUnsigned || isSigned) && words.size() > 1)) && words.size() > (longs || isShort ? 0 : 1)) words.removeAll(QStringLiteral("int"));
    const QString rest = words.join(QLatin1Char(' '));
    const type_metatype meta = isUnsigned ? TYPE_UINT : TYPE_INT;
    if (longs && rest == QLatin1String("double")) return types->getBase(windows_ ? 8 : 10, TYPE_FLOAT);
    if (longs && rest.isEmpty()) return types->getBase(longs > 1 ? 8 : longSize, meta);
    if (isShort && rest.isEmpty()) return types->getBase(2, meta);
    if (rest.isEmpty() || rest == QLatin1String("int") || rest == QLatin1String("__int32")) return isUnsigned || isSigned || !rest.isEmpty() ? types->getBase(4, meta) : nullptr;
    if (rest == QLatin1String("char")) return isUnsigned ? types->getBase(1, TYPE_UINT) : types->getTypeChar(1);
    if (rest == QLatin1String("__int8")) return types->getBase(1, meta);
    if (rest == QLatin1String("__int16")) return types->getBase(2, meta);
    if (rest == QLatin1String("__int64")) return types->getBase(8, meta);
    if (isUnsigned || isSigned || longs || isShort) return nullptr;
    static const QHash<QString, std::pair<int, type_metatype>> simple{
        {"bool", {1, TYPE_BOOL}}, {"_Bool", {1, TYPE_BOOL}}, {"float", {4, TYPE_FLOAT}}, {"double", {8, TYPE_FLOAT}}, {"int8_t", {1, TYPE_INT}},
        {"uint8_t", {1, TYPE_UINT}}, {"int16_t", {2, TYPE_INT}}, {"uint16_t", {2, TYPE_UINT}}, {"int32_t", {4, TYPE_INT}}, {"uint32_t", {4, TYPE_UINT}},
        {"int64_t", {8, TYPE_INT}}, {"uint64_t", {8, TYPE_UINT}}, {"byte", {1, TYPE_UINT}}, {"undefined1", {1, TYPE_UNKNOWN}},
        {"undefined2", {2, TYPE_UNKNOWN}}, {"undefined4", {4, TYPE_UNKNOWN}}, {"undefined8", {8, TYPE_UNKNOWN}}};
    if (const auto it = simple.constFind(rest); it != simple.cend()) return types->getBase(it->first, it->second);
    static const QSet<QString> wordSigned{"ssize_t", "intptr_t", "ptrdiff_t"}, wordUnsigned{"size_t", "uintptr_t"};
    const QString plain = rest.startsWith(QLatin1String("std::")) ? rest.mid(5) : rest;
    if (wordSigned.contains(plain)) return types->getBase(pointerSize(), TYPE_INT);
    if (wordUnsigned.contains(plain)) return types->getBase(pointerSize(), TYPE_UINT);
    if (rest == QLatin1String("void")) return types->getTypeVoid();
    if (rest == QLatin1String("code")) return types->getTypeCode();
    if (rest == QLatin1String("char8_t")) return types->getTypeChar(1);
    if (rest == QLatin1String("char16_t")) return types->getTypeChar(2);
    if (rest == QLatin1String("char32_t")) return types->getTypeChar(4);
    if (rest == QLatin1String("wchar_t")) return types->getTypeChar(windows_ ? 2 : 4);
    return nullptr;
}

Datatype* LiveArchitecture::stub(const QString& name, bool isUnion)
{
    Datatype* s = isUnion ? static_cast<Datatype*>(types->getTypeUnion(name.toStdString())) : types->getTypeStruct(name.toStdString());
    named_.insert(name, s);
    return s;
}

// Décrite comme Ghidra la lit de son client : TypeFactory n'ouvre pas d'autre accès aux décalages imposés.
void LiveArchitecture::defineRecord(Datatype* record, bool isUnion, int4 size, vector<Field> fields)
{
    // Au même décalage, le plus grand l'emporte : une classe de base vide ne cache pas le premier membre.
    if (!isUnion)
        std::stable_sort(fields.begin(), fields.end(), [](const Field& l, const Field& r) { return l.at != r.at ? l.at < r.at : l.first != r.first ? l.first < r.first : l.type->getSize() > r.type->getSize(); });
    std::ostringstream text;
    XmlEncode out(text, false);
    out.openElement(ELEM_TYPE);
    out.writeString(ATTRIB_NAME, record->getName());
    out.writeUnsignedInteger(ATTRIB_ID, record->getId());
    out.writeString(ATTRIB_METATYPE, isUnion ? "union" : "struct");
    out.writeSignedInteger(ATTRIB_SIZE, size);
    out.writeSignedInteger(ATTRIB_ALIGNMENT, 1);
    int4 end = 0, id = 0;
    for (const Field& f : fields) {
        if (f.bits) {
            const auto meta = f.type->getMetatype();
            if (isUnion || f.name.isEmpty() || f.at < end || f.bits < 1 || f.bits > 64 || f.first < 0 || f.first > 7 ||
                f.at > size - (f.first + f.bits + 7) / 8 ||
                (meta != TYPE_UINT && meta != TYPE_INT && meta != TYPE_BOOL && meta != TYPE_ENUM_UINT && meta != TYPE_ENUM_INT)) continue;
            out.openElement(ELEM_BITFIELD);
            out.writeString(ATTRIB_NAME, f.name.toStdString());
            out.writeSignedInteger(ATTRIB_ID, id++);
            out.writeSignedInteger(ATTRIB_OFFSET, f.at);
            out.writeSignedInteger(ATTRIB_FIRST, f.first);
            out.writeSignedInteger(ATTRIB_SIZE, f.bits);
            f.type->encodeRef(out);
            out.closeElement(ELEM_BITFIELD);
            continue;
        }
        if (f.name.isEmpty() || (isUnion ? f.at != 0 : f.at < end) || f.at + f.type->getSize() > size) continue;
        out.openElement(ELEM_FIELD);
        out.writeString(ATTRIB_NAME, f.name.toStdString());
        out.writeSignedInteger(ATTRIB_OFFSET, f.at);
        f.type->encodeRef(out);
        out.closeElement(ELEM_FIELD);
        end = f.at + f.type->getSize();
    }
    out.closeElement(ELEM_TYPE);
    decodeText(text.str());
}

Datatype* LiveArchitecture::defineEnum(const QString& name, int4 size, const vector<std::pair<QString, qint64>>& values)
{
    const bool isSigned = std::any_of(values.begin(), values.end(), [](const auto& v) { return v.second < 0; });
    std::ostringstream text;
    XmlEncode out(text, false);
    out.openElement(ELEM_TYPE);
    out.writeString(ATTRIB_NAME, name.toStdString());
    out.writeString(ATTRIB_METATYPE, isSigned ? "enum_int" : "enum_uint");
    out.writeSignedInteger(ATTRIB_SIZE, size);
    for (const auto& [label, value] : values) {
        if (label.isEmpty()) continue;
        out.openElement(ELEM_VAL);
        out.writeString(ATTRIB_NAME, label.toStdString());
        out.writeSignedInteger(ATTRIB_VALUE, value);
        out.closeElement(ELEM_VAL);
    }
    out.closeElement(ELEM_TYPE);
    return decodeText(text.str());
}

Datatype* LiveArchitecture::named(const QString& name, int depth)
{
    if (const auto it = named_.constFind(name); it != named_.cend()) return *it;
    const bool known = answers_.contains(name);
    const QJsonObject a = known ? answers_.value(name) : askDebugger({{"need", "type"}, {"name", name}});
    if (!known) answers_.insert(name, a);
    const QString kind = a.value("kind").toString();
    const string id = name.toStdString();
    const int4 size = a.value("size").toInt();
    Datatype* result = nullptr;
    if (kind == QLatin1String("typedef")) {
        Datatype* to = parseType(a.value("to").toString(), depth);
        result = to && to->getMetatype() != TYPE_VOID ? types->getTypedef(to, id, 0, 0) : to;
    } else if (kind == QLatin1String("enum") && size > 0 && size <= 8) {
        const QJsonArray list = a.value("values").toArray();
        vector<std::pair<QString, qint64>> values;
        for (const QJsonValue& v : list) values.emplace_back(v.toArray().at(0).toString(), v.toArray().at(1).toInteger());
        result = defineEnum(name, size, values);
    } else if ((kind == QLatin1String("struct") || kind == QLatin1String("union")) && size > 0) {
        if (depth > kTypeDepth) return nullptr; // redemandé plus près de la surface s'il le faut
        const bool isUnion = kind == QLatin1String("union");
        Datatype* s = stub(name, isUnion); // avant les champs : une structure peut se désigner elle-même
        vector<Field> fields;
        const QJsonArray list = a.value("fields").toArray();
        for (const QJsonValue& v : list) {
            const QJsonObject f = v.toObject();
            const int4 width = f.value("size").toInt();
            Datatype* t = parseType(f.value("type").toString(), depth + 1);
            if (!t || t->getMetatype() == TYPE_VOID || (width > 0 && t->getSize() != width) || t->isIncomplete())
                t = width > 8 ? types->getTypeArray(width, unknown(1)) : width > 0 ? unknown(width) : nullptr;
            if (t) fields.push_back({f.value("name").toString(), t, f.value("at").toInt(), f.value("first").toInt(), f.value("bits").toInt()});
        }
        defineRecord(s, isUnion, size, std::move(fields));
        return s;
    }
    named_.insert(name, result);
    return result;
}

// « fn<int;Objet*;...> » : fonction qui rend un int et reçoit un Objet* puis d'autres arguments.
Datatype* LiveArchitecture::functionType(const QString& text, int depth)
{
    QStringList parts;
    int nested = 0;
    QString part;
    for (qsizetype i = 3; i < text.size() - 1; ++i) {
        const QChar c = text[i];
        if (c == QLatin1Char('<') || c == QLatin1Char('(')) ++nested;
        if (c == QLatin1Char('>') || c == QLatin1Char(')')) --nested;
        if (c == QLatin1Char(';') && nested == 0) parts << part, part.clear();
        else part += c;
    }
    parts << part;
    PrototypePieces p;
    p.model = defaultfp;
    p.outtype = parseType(parts.takeFirst(), depth + 1);
    p.firstVarArgSlot = -1;
    if (!p.outtype || p.outtype->isIncomplete()) return types->getTypeCode();
    for (const QString& a : std::as_const(parts)) {
        if (a == QLatin1String("...")) {
            p.firstVarArgSlot = static_cast<int4>(p.intypes.size());
            break;
        }
        Datatype* t = parseType(a, depth + 1);
        if (!t || t->getMetatype() == TYPE_VOID || t->isIncomplete()) return types->getTypeCode();
        p.intypes.push_back(t);
        p.innames.emplace_back();
    }
    try {
        return types->getTypeCode(p);
    } catch (const LowlevelError&) { // argument que la convention d'appel refuse
        return types->getTypeCode();
    }
}

Datatype* LiveArchitecture::parseType(const QString& text, int depth)
{
    QString t = text.simplified();
    if (t.contains(QLatin1String("(*")) || t.endsWith(QLatin1Char(')'))) return pointerTo(types->getTypeCode()); // pointeur de fonction
    vector<int4> dimensions;
    while (t.endsWith(QLatin1Char(']'))) {
        const qsizetype open = t.lastIndexOf(QLatin1Char('['));
        bool ok = false;
        const int n = open < 0 ? 0 : t.mid(open + 1, t.size() - open - 2).toInt(&ok);
        if (!ok || n <= 0) return nullptr;
        dimensions.push_back(n);
        t = t.left(open).trimmed();
    }
    int pointers = 0;
    auto strip = [&t](const char* word) { // qualificatif en queue : « char* const »
        const QLatin1String w(word);
        if (!t.endsWith(w) || (t.size() > w.size() && (t[t.size() - w.size() - 1].isLetterOrNumber() || t[t.size() - w.size() - 1] == QLatin1Char('_')))) return false;
        t = t.left(t.size() - w.size()).trimmed();
        return true;
    };
    for (bool more = true; more;) {
        more = strip("const") || strip("volatile") || strip("__restrict") || strip("restrict");
        if (t.endsWith(QLatin1Char('*')) || t.endsWith(QLatin1Char('&'))) {
            if (t.endsWith(QLatin1String("&&"))) t.chop(1);
            t = t.left(t.size() - 1).trimmed();
            ++pointers;
            more = true;
        }
    }
    static const QStringList prefixes{"const ", "volatile ", "struct ", "class ", "enum ", "union "};
    for (bool more = true; more;) {
        more = false;
        for (const QString& p : prefixes)
            if (t.startsWith(p)) t = t.mid(p.size()).trimmed(), more = true;
    }
    if (t.isEmpty()) return nullptr;
    Datatype* type = t.startsWith(QLatin1String("fn<")) ? functionType(t, depth) : basic(t);
    if (!type) type = named(t, depth);
    if (!type) {
        if (!pointers) return nullptr;
        type = types->getTypeVoid(); // pointeur vers un type inconnu
    }
    for (; pointers > 0; --pointers) type = pointerTo(type);
    if (type->getMetatype() == TYPE_VOID && !dimensions.empty()) return nullptr;
    for (const int4 n : dimensions) {
        if (type->isIncomplete()) return nullptr;
        type = types->getTypeArray(n, type);
    }
    return type;
}

string LiveArchitecture::textOf(const Datatype* t) const
{
    if (!t) return {};
    if (!t->getDisplayName().empty()) return t->getDisplayName();
    if (const auto* p = dynamic_cast<const TypePointer*>(t)) {
        const string to = textOf(p->getPtrTo());
        return to.empty() ? string("void *") : to + (to.back() == '*' ? "*" : " *");
    }
    if (dynamic_cast<const TypeArray*>(t)) { // int[2][3] : la dimension extérieure d'abord
        string sizes;
        while (const auto* a = dynamic_cast<const TypeArray*>(t)) {
            sizes += "[" + std::to_string(a->numElements()) + "]";
            t = a->getBase();
        }
        return textOf(t) + sizes;
    }
    if (t->getMetatype() == TYPE_CODE) return "code";
    return "undefined" + std::to_string(t->getSize());
}

// proto : {"ret": "int", "args": [{"type": "char*", "name": "s"}], "va": vrai si « … », "model": "__stdcall"}
void LiveArchitecture::setPrototype(Funcdata* fd, const QJsonObject& proto)
{
    if (const QString own = prototypes.value(QString::fromStdString(fd->getName()), proto.value("c").toString()); !own.isEmpty()) {
        try {
            PrototypePieces p = readPrototype(own);
            p.name = fd->getName();
            fd->getFuncProto().setPieces(p);
            if (proto.value("noreturn").toBool()) fd->getFuncProto().setNoReturn(true);
            return;
        } catch (const Invalid&) {} // type supprimé depuis : le prototype connu par ailleurs
    }
    if (proto.contains(QLatin1String("args"))) {
        PrototypePieces p;
        const string model = proto.value("model").toString().toStdString();
        p.model = !model.empty() && hasModel(model) ? getModel(model) : defaultfp;
        p.name = fd->getName();
        p.outtype = parseType(proto.value("ret").toString(), 0);
        const bool knownReturn = p.outtype && !p.outtype->isIncomplete();
        if (!knownReturn) p.outtype = types->getTypeVoid();
        bool complete = true;
        int index = 0;
        const QJsonArray args = proto.value("args").toArray();
        for (const QJsonValue& v : args) {
            const QJsonObject a = v.toObject();
            ++index;
            Datatype* t = parseType(a.value("type").toString(), 0);
            if (!t || t->getMetatype() == TYPE_VOID || t->isIncomplete()) {
                const int4 size = a.value("size").toInt();
                if (size <= 0) {
                    complete = false;
                    break;
                }
                t = size > 8 ? types->getTypeArray(size, unknown(1)) : unknown(size);
            }
            if (t->getMetatype() == TYPE_ARRAY && size_t(t->getSize()) > 0 && a.value("type").toString().contains(QLatin1Char('['))) t = pointerTo(static_cast<TypeArray*>(t)->getBase());
            p.intypes.push_back(t);
            const string name = a.value("name").toString().toStdString();
            p.innames.push_back(name.empty() ? "param_" + std::to_string(index) : name);
        }
        p.firstVarArgSlot = proto.value("va").toBool() ? static_cast<int4>(p.intypes.size()) : -1;
        if (complete) {
            fd->getFuncProto().setPieces(p);
            if (!knownReturn) fd->getFuncProto().setOutputLock(false);
        }
    }
    if (proto.value("noreturn").toBool()) fd->getFuncProto().setNoReturn(true);
}

// ------------------------------------------------------------------ déclarations C de l'utilisateur
// Morceaux séparés par 'separator' hors des accolades et des parenthèses, avec la ligne où ils commencent.
vector<std::pair<QString, int>> split(const QString& text, QChar separator)
{
    vector<std::pair<QString, int>> out;
    QString part;
    int depth = 0, line = 1, start = 1;
    for (const QChar c : text) {
        if (QStringLiteral("{([").contains(c)) ++depth;
        if (QStringLiteral("})]").contains(c)) --depth;
        if (c == separator && depth <= 0) {
            out.emplace_back(part, start);
            part.clear();
        } else {
            if (part.trimmed().isEmpty() && !c.isSpace()) start = line;
            part += c;
        }
        if (c == QLatin1Char('\n')) ++line;
    }
    out.emplace_back(part, start);
    return out;
}

QString withoutComments(QString text)
{
    static const QRegularExpression comment(QStringLiteral("//[^\n]*|/\\*.*?\\*/"), QRegularExpression::DotMatchesEverythingOption);
    for (auto m = comment.match(text); m.hasMatch(); m = comment.match(text, m.capturedStart() + 1))
        text.replace(m.capturedStart(), m.capturedLength(), QLatin1Char(' ') + QString(m.captured().count(QLatin1Char('\n')), QLatin1Char('\n')));
    return text;
}

// Les mots du C que la grammaire de Ghidra n'a pas (unsigned int, uint32_t) deviennent les siens ; les types du programme
// désignés par le texte sont chargés, sans quoi elle n'y verrait que des noms inconnus.
QString LiveArchitecture::normalized(const QString& text)
{
    static const QRegularExpression word(QStringLiteral("[A-Za-z_]\\w*|\\s+|."), QRegularExpression::DotMatchesEverythingOption);
    static const QSet<QString> arithmetic{"unsigned", "signed", "long", "short", "int", "char", "double", "__int8", "__int16", "__int32", "__int64"};
    static const QSet<QString> qualifiers{"const", "volatile", "restrict", "struct", "union", "enum", "class", "typedef", "extern", "static"};
    QString out;
    QStringList run;
    bool typePlace = true; // un nom de type peut venir ici
    int depth = 0;
    auto flush = [&] {
        if (run.isEmpty()) return;
        Datatype* t = basic(run.join(QLatin1Char(' ')));
        if (!t) throw Invalid{QStringLiteral("unknown|") + run.join(QLatin1Char(' '))};
        out += QString::fromStdString(t->getName()) + QLatin1Char(' ');
        run.clear();
        typePlace = false;
    };
    for (auto it = word.globalMatch(text); it.hasNext();) {
        const QString w = it.next().captured();
        if (w.trimmed().isEmpty()) {
            if (run.isEmpty()) out += QLatin1Char(' ');
            continue;
        }
        if (arithmetic.contains(w)) {
            run << w;
            continue;
        }
        flush();
        if (qualifiers.contains(w)) {
            static const QSet<QString> dropped{"class", "struct", "union", "enum"}; // la grammaire n'admet pas « struct » devant un type connu
            if (!dropped.contains(w)) out += w;
            typePlace = true;
            continue;
        }
        const bool name = w[0].isLetter() || w[0] == QLatin1Char('_');
        if (name && typePlace) {
            typePlace = false;
            Datatype* t = w == QLatin1String("void") ? types->getTypeVoid() : basic(w);
            if (t && w != QLatin1String("code")) {
                out += QString::fromStdString(t->getName());
                continue;
            }
            if (!types->findByName(w.toStdString()) && !named(w, 0)) throw Invalid{QStringLiteral("unknown|") + w};
        }
        if (w == QLatin1String("(")) ++depth;
        if (w == QLatin1String(")")) --depth;
        if (w == QLatin1String("(") || (w == QLatin1String(",") && depth > 0)) typePlace = true;
        else if (w == QLatin1String("*") || w == QLatin1String(".")) typePlace = false;
        out += w;
    }
    flush();
    return out;
}

Datatype* LiveArchitecture::readType(const QString& text)
{
    const QString c = normalized(text.trimmed());
    QStringList ways{c};
    // « int[8] » : la grammaire veut un nom devant les crochets.
    if (const qsizetype open = c.indexOf(QLatin1Char('[')); open > 0) ways << c.left(open) + QStringLiteral(" _ ") + c.mid(open);
    for (const QString& way : std::as_const(ways)) {
        std::istringstream in(way.toStdString());
        string name;
        try {
            if (Datatype* t = parse_type(in, name, this); t && t->getMetatype() != TYPE_VOID && !t->isIncomplete()) return t;
        } catch (const LowlevelError&) {}
    }
    throw Invalid{QStringLiteral("syntax|") + text.simplified()};
}

PrototypePieces LiveArchitecture::readPrototype(const QString& text)
{
    QString c = normalized(text.trimmed());
    while (c.endsWith(QLatin1Char(';')) || c.endsWith(QLatin1Char(' '))) c.chop(1);
    std::istringstream in((c + QLatin1Char(';')).toStdString());
    PrototypePieces p;
    try {
        parse_protopieces(p, in, this);
    } catch (const LowlevelError&) {
        throw Invalid{QStringLiteral("syntax|") + text.simplified()};
    }
    if (!p.model) p.model = defaultfp;
    if (p.intypes.size() == 1 && p.intypes[0]->getMetatype() == TYPE_VOID) p.intypes.clear(), p.innames.clear();
    for (size_t i = 0; i < p.intypes.size(); ++i) {
        if (p.intypes[i]->getMetatype() == TYPE_VOID || p.intypes[i]->isIncomplete()) throw Invalid{QStringLiteral("syntax|") + text.simplified()};
        if (i < p.innames.size() && p.innames[i].empty()) p.innames[i] = "param_" + std::to_string(i + 1);
    }
    return p;
}

int4 LiveArchitecture::alignmentOf(const Datatype* t) const
{
    if (const auto* a = dynamic_cast<const TypeArray*>(t)) return alignmentOf(a->getBase());
    int4 widest = 1;
    if (const auto* s = dynamic_cast<const TypeStruct*>(t))
        for (auto f = s->beginField(); f != s->endField(); ++f) widest = std::max(widest, alignmentOf(f->type));
    else if (const auto* u = dynamic_cast<const TypeUnion*>(t))
        for (int4 i = 0; i < u->numDepend(); ++i) widest = std::max(widest, alignmentOf(u->getDepend(i)));
    else if (windows_ && t->getSize() == 8) return 8; // la table lue par Ghidra vaut pour les arguments (voir add)
    else return std::max(1, t->getAlignment());
    return widest;
}

void LiveArchitecture::declareRecord(const QString& name, bool isUnion, const QString& body)
{
    if (const Datatype* known = named_.value(name); known && std::find(declared_.begin(), declared_.end(), known) != declared_.end())
        throw Invalid{QStringLiteral("twice|") + name};
    Datatype* record = stub(name, isUnion);
    vector<Field> fields;
    int4 at = 0, size = 0, widest = 1, bits = 0;
    for (const auto& [text, line] : split(body, QLatin1Char(';'))) {
        if (text.trimmed().isEmpty()) continue;
        if (text.contains(QLatin1Char('{'))) throw Invalid{QStringLiteral("nested|") + text.simplified()};
        std::istringstream in((normalized(text.trimmed()) + QLatin1Char(';')).toStdString());
        CParse parser(this, 4096);
        if (!parser.parseStream(in, CParse::doc_declaration) || !parser.getResultDeclarations()) throw Invalid{QStringLiteral("syntax|") + text.simplified()};
        for (TypeDeclarator* d : *parser.getResultDeclarations()) {
            Datatype* t = d->isValid() ? d->buildType(this) : nullptr;
            if (!t || t->getMetatype() == TYPE_VOID || t->isIncomplete() || d->getIdentifier().empty()) throw Invalid{QStringLiteral("syntax|") + text.simplified()};
            const QString field = QString::fromStdString(d->getIdentifier());
            if (d->getNumBits() > 0) { // champs de bits : une même case porte leurs noms réunis
                if (bits > 0 && bits + d->getNumBits() <= t->getSize() * 8 && fields.back().type->getSize() == t->getSize()) {
                    fields.back().name += QLatin1Char('_') + field;
                    bits += d->getNumBits();
                    continue;
                }
                bits = d->getNumBits();
            } else {
                bits = 0;
            }
            const int4 align = alignmentOf(t);
            widest = std::max(widest, align);
            if (!isUnion) at = (size + align - 1) / align * align;
            fields.push_back({field, t, at});
            size = std::max(size, at + t->getSize());
        }
    }
    if (fields.empty()) throw Invalid{QStringLiteral("empty|") + name};
    size = (size + widest - 1) / widest * widest;
    defineRecord(record, isUnion, size, std::move(fields));
    declared_.push_back(record);
}

void LiveArchitecture::declareEnum(const QString& name, int4 size, const QString& body)
{
    vector<std::pair<QString, qint64>> values;
    qint64 next = 0;
    static const QRegularExpression entry(QStringLiteral("^([A-Za-z_]\\w*)(\\s*=\\s*(-?)(0x[0-9A-Fa-f]+|\\d+|'.'))?$"));
    for (const auto& [text, line] : split(body, QLatin1Char(','))) {
        if (text.trimmed().isEmpty()) continue;
        const auto m = entry.match(text.trimmed());
        if (!m.hasMatch()) throw Invalid{QStringLiteral("syntax|") + text.simplified()};
        if (const QString v = m.captured(4); !v.isEmpty()) {
            next = v.startsWith(QLatin1Char('\'')) ? v[1].unicode() : static_cast<qint64>(v.toULongLong(nullptr, 0));
            if (!m.captured(3).isEmpty()) next = -next;
        }
        values.emplace_back(m.captured(1), next++);
    }
    if (values.empty()) throw Invalid{QStringLiteral("empty|") + name};
    Datatype* t = defineEnum(name, size, values);
    named_.insert(name, t);
    declared_.push_back(t);
}

void LiveArchitecture::declareOne(const QString& text)
{
    static const QRegularExpression record(QStringLiteral("^(typedef\\s+)?(struct|class|union)\\b\\s*(\\w*)\\s*\\{(.*)\\}\\s*(\\w*)$"), QRegularExpression::DotMatchesEverythingOption);
    static const QRegularExpression list(QStringLiteral("^(typedef\\s+)?enum\\b\\s*(?:class\\b\\s*)?(\\w*)\\s*(?::\\s*([\\w ]+?)\\s*)?\\{(.*)\\}\\s*(\\w*)$"), QRegularExpression::DotMatchesEverythingOption);
    static const QRegularExpression function(QStringLiteral("([A-Za-z_]\\w*)\\s*\\([^()]*(\\([^()]*\\)[^()]*)*\\)$"));
    const QString t = text.trimmed();
    if (const auto m = record.match(t); m.hasMatch()) {
        const bool isUnion = m.captured(2) == QLatin1String("union");
        const QString tag = m.captured(3), alias = m.captured(5);
        if (tag.isEmpty() && alias.isEmpty()) throw Invalid{QStringLiteral("unnamed|") + t.left(40).simplified()};
        declareRecord(tag.isEmpty() ? alias : tag, isUnion, m.captured(4));
        if (!tag.isEmpty() && !alias.isEmpty() && tag != alias) named_.insert(alias, types->getTypedef(declared_.back(), alias.toStdString(), 0, 0));
        return;
    }
    if (const auto m = list.match(t); m.hasMatch()) {
        const QString name = m.captured(5).isEmpty() ? m.captured(2) : m.captured(5);
        if (name.isEmpty()) throw Invalid{QStringLiteral("unnamed|") + t.left(40).simplified()};
        const Datatype* base = m.captured(3).isEmpty() ? nullptr : basic(m.captured(3));
        if (!m.captured(3).isEmpty() && !base) throw Invalid{QStringLiteral("unknown|") + m.captured(3)};
        return declareEnum(name, base ? base->getSize() : 4, m.captured(4));
    }
    if (t.startsWith(QLatin1String("typedef"))) {
        std::istringstream in((normalized(t) + QLatin1Char(';')).toStdString());
        CParse parser(this, 4096);
        if (!parser.parseStream(in, CParse::doc_declaration) || !parser.getResultDeclarations() || parser.getResultDeclarations()->size() != 1)
            throw Invalid{QStringLiteral("syntax|") + t.simplified()};
        const TypeDeclarator* d = parser.getResultDeclarations()->front();
        Datatype* to = d->isValid() ? d->buildType(this) : nullptr;
        if (!to || d->getIdentifier().empty()) throw Invalid{QStringLiteral("syntax|") + t.simplified()};
        Datatype* made = types->getTypedef(to, d->getIdentifier(), 0, 0);
        named_.insert(QString::fromStdString(d->getIdentifier()), made);
        declared_.push_back(made);
        return;
    }
    if (const auto m = function.match(t); m.hasMatch()) {
        readPrototype(t);
        prototypes.insert(m.captured(1), t);
        return;
    }
    throw Invalid{QStringLiteral("syntax|") + t.left(60).simplified()};
}

std::optional<LiveArchitecture::Mistake> LiveArchitecture::declare(const QString& source)
{
    std::optional<Mistake> first;
    for (const auto& [text, line] : split(withoutComments(source), QLatin1Char(';'))) {
        if (text.trimmed().isEmpty()) continue;
        QString error;
        try {
            declareOne(text);
        } catch (const Invalid& e) {
            error = e.error;
        } catch (const LowlevelError&) {
            error = QStringLiteral("syntax|") + text.left(60).simplified();
        }
        if (!error.isEmpty() && !first) first = Mistake{error, line};
    }
    return first;
}

QString LiveArchitecture::prototypeText(const Funcdata* fd) const
{
    const FuncProto& proto = fd->getFuncProto();
    auto spaced = [](const string& type, const string& name) { return QString::fromStdString(type + (type.back() == '*' ? "" : " ") + name); };
    QStringList args;
    for (int4 i = 0; i < proto.numParams(); ++i) {
        const ProtoParameter* p = proto.getParam(i);
        args << spaced(textOf(p->getType()), p->getName().empty() ? "param_" + std::to_string(i + 1) : p->getName());
    }
    if (proto.isDotdotdot()) args << QStringLiteral("...");
    QString name = QString::fromStdString(fd->getName());
    static const QRegularExpression odd(QStringLiteral("\\W+"));
    const string out = proto.getOutputType() ? textOf(proto.getOutputType()) : string("void");
    return spaced(out.empty() ? "void" : out, name.replace(odd, QStringLiteral("_")).toStdString()) + QLatin1Char('(') +
           (args.isEmpty() ? QStringLiteral("void") : args.join(QStringLiteral(", "))) + QLatin1Char(')');
}

// ------------------------------------------------------------------ variables locales
// Place d'une variable, stable d'une décompilation à l'autre (le nom, lui, change avec le type) : stockage et première
// instruction, ou empreinte de l'instruction qui la produit. Adresses comptées depuis le début de la fonction.
QString placeOf(const Symbol* symbol, const Varnode* vn, Funcdata& fd)
{
    const uint64_t start = fd.getAddress().getOffset();
    auto dynamic = [start](uint64_t hash, const Address& at) {
        return QStringLiteral("h:%1:%2").arg(static_cast<qulonglong>(hash), 0, 16).arg(static_cast<qint64>(at.getOffset() - start));
    };
    const SymbolEntry* e = symbol->getFirstWholeMap();
    if (!e) return {};
    if (e->isDynamic()) return dynamic(static_cast<const DynamicEntry*>(e)->getHash(), e->getFirstUseAddress());
    const Address& at = static_cast<const MapEntry*>(e)->getAddr();
    if (at.getSpace()->getType() == IPTR_INTERNAL) {
        if (!vn) return {};
        DynamicHash hash;
        hash.uniqueHash(vn, &fd);
        return hash.getHash() ? dynamic(hash.getHash(), hash.getAddress()) : QString();
    }
    const Address use = e->getFirstUseAddress();
    return QStringLiteral("s:%1:%2:%3").arg(QString::fromStdString(at.getSpace()->getName())).arg(static_cast<qulonglong>(at.getOffset()), 0, 16)
        .arg(use.isInvalid() ? QStringLiteral("-") : QString::number(static_cast<qint64>(use.getOffset() - start)));
}

void setVariable(Funcdata& fd, LiveArchitecture& arch, const QString& place, Datatype* type)
{
    const QStringList p = place.split(QLatin1Char(':'));
    const Address start = fd.getAddress();
    ScopeLocal* scope = fd.getScopeLocal();
    Symbol* symbol = nullptr;
    if (p.size() == 3 && p[0] == QLatin1String("h")) {
        symbol = scope->addDynamicSymbol("", type, start + p[2].toLongLong(), p[1].toULongLong(nullptr, 16));
    } else if (p.size() == 4 && p[0] == QLatin1String("s")) {
        AddrSpace* space = arch.getSpaceByName(p[1].toStdString());
        if (!space) return;
        const Address at(space, p[2].toULongLong(nullptr, 16));
        const Address use = p[3] == QLatin1String("-") ? Address() : start + p[3].toLongLong();
        if (scope->findOverlap(at, type->getSize()) && use.isInvalid()) return;
        if (MapEntry* e = scope->addSymbol("", type, at, use)) symbol = e->getSymbol();
    }
    if (symbol) scope->setAttribute(symbol, Varnode::typelock);
}

// Méthode dont l'objet est connu : la fonction, déjà décompilée une fois, garde les arguments trouvés ; le premier devient
// « this », avec son type. Faux si l'utilisateur a choisi un autre type.
bool setSelf(Funcdata& fd, LiveArchitecture& arch, Datatype* type, bool thiscall)
{
    if (!type || type->getMetatype() != TYPE_PTR) return false;
    FuncProto& proto = fd.getFuncProto();
    if (proto.isInputLocked()) return false;
    PrototypePieces p;
    p.model = thiscall && arch.hasModel("__thiscall") ? arch.getModel("__thiscall") : arch.defaultfp;
    p.name = fd.getName();
    p.outtype = proto.getOutputType();
    p.firstVarArgSlot = -1;
    p.intypes.push_back(type);
    p.innames.push_back("this");
    // Le moteur a pu reconnaître lui-même la convention d'une méthode : le premier argument est alors déjà l'objet.
    for (int4 i = thiscall && proto.getModelName() != "__thiscall" && proto.getModelName() != "__fastcall" ? 0 : 1; i < proto.numParams(); ++i) {
        p.intypes.push_back(proto.getParam(i)->getType());
        p.innames.push_back("param_" + std::to_string(p.intypes.size()));
    }
    ScopeLocal* scope = fd.getScopeLocal();
    vector<ParameterPieces> places;
    p.model->assignParameterStorage(p, places, true);
    if (places.size() < 2) return false;
    if (const SymbolEntry* e = scope->findOverlap(places[1].addr, type->getSize()); e && e->getSymbol()->isTypeLocked()) return false;
    arch.clearAnalysis(&fd);
    proto.setPieces(p);
    proto.setOutputLock(false);
    return true;
}

// ------------------------------------------------------------------ structure déduite de l'usage d'un pointeur
class UsedFields {
public:
    explicit UsedFields(LiveArchitecture& arch) : arch_(arch) {}
    void follow(const Varnode* vn, int64_t at, int depth = 0)
    {
        if (depth > 40 || !seen_.insert({vn, at}).second) return;
        for (auto it = vn->beginDescend(); it != vn->endDescend(); ++it) {
            const PcodeOp* op = *it;
            const Varnode* out = op->getOut();
            auto constant = [op](int4 i) { return static_cast<int64_t>(sign_extend(op->getIn(i)->getOffset(), op->getIn(i)->getSize() * 8 - 1)); };
            switch (op->code()) {
            case CPUI_COPY: case CPUI_CAST: case CPUI_MULTIEQUAL: case CPUI_INDIRECT: follow(out, at, depth + 1); break;
            case CPUI_INT_ADD: {
                const int4 other = op->getIn(0) == vn ? 1 : 0;
                if (op->getIn(other)->isConstant()) follow(out, at + constant(other), depth + 1);
                break;
            }
            case CPUI_PTRSUB:
                if (op->getIn(0) == vn) follow(out, at + constant(1), depth + 1);
                break;
            case CPUI_PTRADD:
                if (op->getIn(0) == vn && op->getIn(1)->isConstant()) follow(out, at + constant(1) * constant(2), depth + 1);
                break;
            case CPUI_LOAD:
                if (op->getIn(1) == vn) add(at, out);
                break;
            case CPUI_STORE:
                if (op->getIn(1) == vn) add(at, op->getIn(2));
                break;
            default: break;
            }
        }
    }
    QString text(const QString& name) const
    {
        QString out = QStringLiteral("struct %1 {\n").arg(name);
        int64_t end = 0;
        for (const auto& [at, type] : fields_) {
            if (at < end) continue; // lecture partielle d'un champ déjà décrit
            if (at > end) out += QStringLiteral("    char pad_%1[%2];\n").arg(end, 0, 16).arg(at - end);
            const string t = arch_.textOf(type);
            out += QStringLiteral("    %1%2field_%3;\n").arg(QString::fromStdString(t), t.back() == '*' ? QString() : QStringLiteral(" ")).arg(at, 0, 16);
            end = at + type->getSize();
        }
        return out + QStringLiteral("};\n");
    }
    bool empty() const { return fields_.empty(); }

private:
    void add(int64_t at, const Varnode* value)
    {
        if (at < 0 || at > 0xFFFF) return;
        Datatype* t = value->getHigh()->getType();
        if (t->getSize() != value->getSize() || t->isIncomplete() || t->getMetatype() == TYPE_STRUCT || t->getMetatype() == TYPE_UNION || t->getMetatype() == TYPE_ARRAY)
            t = arch_.types->getBase(value->getSize(), TYPE_UNKNOWN);
        if (t->getSize() > 8 || (t->getSize() & (t->getSize() - 1))) return;
        Datatype*& known = fields_[at];
        if (!known || t->getSize() > known->getSize() || (known->getMetatype() == TYPE_UNKNOWN && t->getSize() == known->getSize())) known = t;
    }
    LiveArchitecture& arch_;
    std::set<std::pair<const Varnode*, int64_t>> seen_;
    std::map<int64_t, Datatype*> fields_;
};

// ------------------------------------------------------------------ réponses du débogueur sur une adresse
bool LiveScope::query(const Address& a) const
{
    if (a.isInvalid() || a.getSpace() != glb->getDefaultDataSpace()) return false;
    const uint64_t at = a.getOffset();
    if (at < kPage || asked_.contains(at)) return false;
    asked_.insert(at);
    QJsonObject o = askDebugger({{"need", "symbol"}, {"at", jsonNumber(at)}});
    if (o.value("own").toBool()) { // type choisi pour une donnée qui commence plus tôt : va-t-il jusqu'ici ?
        Datatype* type = nullptr;
        try {
            type = arch_.readType(o.value("type").toString());
        } catch (const Invalid&) {} // supprimé depuis
        if (type && at < jsonUnsigned(o.value("start")) + static_cast<uint64_t>(type->getSize())) o.insert("size", type->getSize());
        else o = askDebugger({{"need", "symbol"}, {"at", jsonNumber(at)}, {"beyond", true}});
    }
    const QString kind = o.value("kind").toString();
    if (kind.isEmpty()) return false;
    auto* self = const_cast<LiveScope*>(this);
    const QString name = o.value("name").toString();
    const Address start(a.getSpace(), o.contains(QLatin1String("start")) ? jsonUnsigned(o.value("start")) : at);
    if (start.getOffset() != at) {
        if (asked_.contains(start.getOffset())) return false;
        asked_.insert(start.getOffset());
    }
    if (kind == QLatin1String("function")) {
        string label = name.toStdString();
        if (label.empty()) glb->nameFunction(start, label);
        FunctionSymbol* symbol = self->addFunction(start, label);
        self->functions.insert(QString::fromStdString(label), start.getOffset());
        if (o.value("part").toBool()) parts_.insert(start.getOffset());
        Funcdata* fd = symbol->getFunction();
        arch_.applyFixup(fd, o.value("raw").toString(name));
        try {
            arch_.setPrototype(fd, o.value("proto").toObject());
        } catch (const LowlevelError&) { // prototype que la convention d'appel refuse : Ghidra le déduira
            fd->getFuncProto().clearUnlockedInput();
        }
        return true;
    }
    if (kind == QLatin1String("import")) { // case de table d'importation : l'appel porte le nom de la fonction
        self->addExternalRef(start, Address(a.getSpace(), jsonUnsigned(o.value("to"))), name.toStdString());
        return true;
    }
    if (kind == QLatin1String("data")) {
        const int4 size = o.value("size").toInt();
        Datatype* type = o.contains(QLatin1String("own")) ? arch_.readType(o.value("type").toString()) : arch_.typeOf(o.value("type").toString());
        const bool typed = type && type->getMetatype() != TYPE_VOID && !type->isIncomplete() && (size <= 0 || type->getSize() == size);
        if (!typed) {
            if (size != 1 && size != 2 && size != 4 && size != 8) return false;
            type = glb->types->getBase(size, TYPE_UNKNOWN);
        }
        int4 index = 0;
        const string label = name.isEmpty() ? buildVariableName(start, Address(), type, index, Varnode::persist) : name.toStdString();
        if (MapEntry* e = self->addSymbol(label, type, start, Address())) {
            self->setAttribute(e->getSymbol(), Varnode::namelock | (typed ? uint4(Varnode::typelock) : 0));
            return true;
        }
    }
    return false;
}

bool LiveScope::isOtherFunction(const Address& a) const
{
    const Funcdata* f = findFunction(a);
    return f && !parts_.contains(a.getOffset());
}

// ------------------------------------------------------------------ printf et scanf
// Arguments d'un appel d'après son format : « "%s : %d" » → char *, int. Rien si le format n'est pas compris en entier.
std::optional<QStringList> formatArguments(const QString& f, bool scan, bool windows, bool wideFunction)
{
    QStringList out;
    for (qsizetype i = 0; i < f.size(); ++i) {
        if (f[i] != QLatin1Char('%')) continue;
        auto next = [&] { return ++i < f.size() ? f[i].toLatin1() : '\0'; };
        char c = next();
        bool skipped = false;
        if (c == '%') continue;
        if (scan && c == '*') skipped = true, c = next();
        while (!scan && c && std::strchr("-+ #0'", c)) c = next();
        for (int part = 0; part < (scan ? 1 : 2); ++part) { // largeur, puis précision
            if (part == 1) {
                if (c != '.') break;
                c = next();
            }
            if (c == '*' && !scan) out << QStringLiteral("int"), c = next();
            while (c >= '0' && c <= '9') c = next();
        }
        QByteArray length;
        while (c && std::strchr("hlLqjztwI", c)) {
            length += c;
            c = next();
            if (length.endsWith('I') && (c == '6' || c == '3')) length += c, length += next(), c = next();
        }
        const bool word = length == "z" || length == "t" || length == "I";
        const bool longest = length == "ll" || length == "q" || length == "j" || length == "L" || length == "I64";
        QString type;
        switch (c) {
        case 'd': case 'i': case 'u': case 'o': case 'x': case 'X': {
            const bool isSigned = c == 'd' || c == 'i';
            if (word) type = isSigned ? QStringLiteral("ssize_t") : QStringLiteral("size_t");
            else type = (isSigned ? QString() : QStringLiteral("unsigned ")) +
                        (longest ? QStringLiteral("long long") : length == "l" ? QStringLiteral("long") : scan && length == "h" ? QStringLiteral("short")
                         : scan && length == "hh"                                                    ? QStringLiteral("char") : QStringLiteral("int"));
            break;
        }
        case 'e': case 'E': case 'f': case 'F': case 'g': case 'G': case 'a': case 'A':
            type = length == "L" ? QStringLiteral("long double") : scan && length != "l" ? QStringLiteral("float") : QStringLiteral("double");
            break;
        case 'c': case 'C': case 's': case 'S': case '[': {
            bool wide = length == "l" || length == "w";
            if (length.isEmpty()) wide = (c == 'C' || c == 'S') != (windows && wideFunction);
            type = wide ? QStringLiteral("wchar_t") : QStringLiteral("char");
            if (!scan && (c == 's' || c == 'S')) type += QLatin1Char('*');
            if (c == '[') {
                if (!scan) return std::nullopt;
                if (next() == '^') next();
                while (i < f.size() && (c = next()) != ']')
                    if (!c) return std::nullopt;
            }
            break;
        }
        case 'p': type = QStringLiteral("void*"); break;
        case 'n': type = scan ? QStringLiteral("int") : QStringLiteral("int*"); break;
        case 'm':
            if (!scan && !windows) continue; // strerror(errno), sans argument
            return std::nullopt;
        default: return std::nullopt; // arguments numérotés, extension inconnue
        }
        if (!skipped) out << (scan ? type + QLatin1Char('*') : type);
    }
    return out;
}

// Adresse constante passée à un appel, derrière les copies et conversions que le moteur y laisse.
std::optional<uint64_t> constantOf(const Varnode* v)
{
    for (int steps = 0; v && steps < 8; ++steps) {
        if (v->isConstant()) return v->getOffset();
        const PcodeOp* op = v->getDef();
        if (!op) return std::nullopt;
        if (op->code() == CPUI_PTRSUB || op->code() == CPUI_INT_ADD) {
            if (!op->getIn(0)->isConstant() || !op->getIn(1)->isConstant()) return std::nullopt;
            return op->getIn(0)->getOffset() + op->getIn(1)->getOffset();
        }
        if (op->code() != CPUI_COPY && op->code() != CPUI_CAST) return std::nullopt;
        v = op->getIn(0);
    }
    return std::nullopt;
}

QString textAt(LoadImage& image, AddrSpace* space, uint64_t at, int unit)
{
    QByteArray raw;
    try {
        for (int i = 0; i < 4096; ++i) {
            uint1 c[4] = {};
            image.loadFill(c, unit, Address(space, at + static_cast<uint64_t>(i * unit)));
            if (std::all_of(c, c + unit, [](uint1 b) { return b == 0; })) {
                if (unit == 1) return QString::fromLatin1(raw); // seuls les « % » comptent
                return unit == 2 ? QString::fromUtf16(reinterpret_cast<const char16_t*>(raw.constData()), raw.size() / 2)
                                 : QString::fromUcs4(reinterpret_cast<const char32_t*>(raw.constData()), raw.size() / 4);
            }
            raw.append(reinterpret_cast<const char*>(c), unit);
        }
    } catch (const DataUnavailError&) {}
    return {};
}

// Donne à chaque appel à arguments variables les types que son format annonce. Vrai s'il y en a : la fonction est alors
// à décompiler de nouveau.
bool applyFormats(Funcdata& fd, LiveArchitecture& arch)
{
    bool found = false;
    for (int4 i = 0; i < fd.numCalls(); ++i) {
        const FuncCallSpecs* call = fd.getCallSpecs(i);
        if (!call->isDotdotdot() || call->getEntryAddress().isInvalid()) continue;
        Funcdata* callee = arch.scope()->findFunction(call->getEntryAddress());
        if (!callee || !callee->getFuncProto().isDotdotdot() || !callee->getFuncProto().isInputLocked()) continue;
        const FuncProto& known = callee->getFuncProto();
        const QString name = QString::fromStdString(callee->getName());
        static const QRegularExpression formatted(QStringLiteral("printf|scanf|^v?syslog|^v?(err|warn)x?$|^error$"));
        const int4 last = known.numParams(); // le format est le dernier argument fixe ; l'entrée 0 de l'appel est sa cible
        if (last < 1 || !formatted.match(name).hasMatch() || call->getOp()->numInput() <= last) continue;
        const auto* pointer = dynamic_cast<const TypePointer*>(known.getParam(last - 1)->getType());
        const int unit = pointer ? pointer->getPtrTo()->getSize() : 0;
        const auto at = constantOf(call->getOp()->getIn(last));
        if (!at || (unit != 1 && unit != 2 && unit != 4)) continue;
        const QString format = textAt(*arch.loader, arch.getDefaultDataSpace(), *at, unit);
        const auto arguments = format.isEmpty() ? std::nullopt : formatArguments(format, name.contains(QLatin1String("scanf")), arch.windows(), unit > 1);
        if (!arguments) continue;
        try {
            PrototypePieces p;
            known.getPieces(p);
            for (const QString& a : *arguments) {
                Datatype* t = arch.typeOf(a);
                if (!t) throw LowlevelError("type");
                p.intypes.push_back(t);
                p.innames.emplace_back();
            }
            p.firstVarArgSlot = -1;
            auto proto = std::make_unique<FuncProto>();
            proto->setInternal(p.model, arch.types->getTypeVoid());
            proto->setPieces(p);
            proto->setOutputLock(known.isOutputLocked());
            proto->setNoReturn(known.isNoReturn());
            fd.getOverride().insertProtoOverride(call->getOp()->getAddr(), proto.release());
            found = true;
        } catch (const LowlevelError&) {} // la convention d'appel refuse un argument : l'appel reste tel quel
    }
    return found;
}

// ------------------------------------------------------------------ rendu
class Renderer {
public:
    Renderer(Funcdata* fd, LiveArchitecture& arch) : fd_(fd), arch_(arch)
    {
        for (auto it = fd->beginOpAll(); it != fd->endOpAll(); ++it) ops_.insert(it->second->getTime(), it->second);
        for (auto it = fd->beginLoc(); it != fd->endLoc(); ++it) vars_.insert((*it)->getCreateIndex(), *it);
        // Une déclaration n'a pas de Varnode. Son élément parent donne l'identifiant du symbole.
        const auto* scope = fd->getScopeLocal();
        for (auto i = scope->begin(); i != scope->end(); ++i) declared_.insert((*i)->getSymbol()->getId(), (*i)->getSymbol());
        for (auto i = scope->beginDynamic(); i != scope->endDynamic(); ++i) declared_.insert((*i)->getSymbol()->getId(), (*i)->getSymbol());
    }

    QJsonArray lines(const string& markup)
    {
        std::istringstream in(markup, std::ios::binary);
        PackedDecode decoder(&arch_);
        decoder.ingestStream(in);
        while (decoder.peekElement() != 0) element(decoder);
        flush();
        return lines_;
    }

private:
    void element(Decoder& d, const Symbol* declaration = nullptr)
    {
        const uint4 id = d.openElement();
        if (id == ELEM_VARDECL) {
            declaration = declared_.value(d.readUnsignedInteger(ATTRIB_SYMREF));
        } else if (id == ELEM_BREAK) {
            flush();
            indent_ = static_cast<int>(d.readSignedInteger(ATTRIB_INDENT));
        } else if (id == ELEM_VARIABLE || id == ELEM_OP || id == ELEM_FUNCNAME || id == ELEM_TYPE || id == ELEM_FIELD || id == ELEM_BITFIELD ||
                   id == ELEM_COMMENT || id == ELEM_LABEL || id == ELEM_VALUE || id == ELEM_SYNTAX) {
            token(id, d, declaration);
        }
        while (d.peekElement() != 0) element(d, declaration);
        d.closeElement(id);
    }

    void token(uint4 element, Decoder& d, const Symbol* declaration)
    {
        int kind = Emit::no_color;
        const PcodeOp* op = nullptr;
        const Varnode* vn = nullptr;
        uint64_t offset = 0;
        while (const uint4 a = d.getNextAttributeId()) {
            if (a == ATTRIB_COLOR) kind = static_cast<int>(d.readUnsignedInteger());
            else if (a == ATTRIB_OPREF) op = ops_.value(static_cast<uintm>(d.readUnsignedInteger()));
            else if (a == ATTRIB_VARREF) vn = vars_.value(static_cast<uint4>(d.readUnsignedInteger()));
            else if (a == ATTRIB_OFF && (element == ELEM_COMMENT || element == ELEM_LABEL)) offset = d.readUnsignedInteger();
        }
        const QString text = QString::fromStdString(d.readString(ATTRIB_CONTENT));
        if (text.isEmpty()) return;
        QJsonObject t{{"s", text}, {"k", kind}};
        if (op) t.insert("a", jsonNumber(op->getAddr().getOffset()));
        if (element == ELEM_COMMENT || element == ELEM_LABEL) t.insert("a", jsonNumber(offset));
        if (element == ELEM_FUNCNAME) {
            t.insert("f", true);
            std::optional<uint64_t> to;
            if (op && op->code() == CPUI_CALL) {
                if (const FuncCallSpecs* call = fd_->getCallSpecs(op)) to = call->getEntryAddress().getOffset();
            } else if (const auto it = arch_.scope()->functions.constFind(text); it != arch_.scope()->functions.cend()) {
                to = *it;
            }
            if (to) t.insert("to", jsonNumber(*to));
        } else if (vn || (declaration && element == ELEM_VARIABLE)) {
            variable(t, vn, op, kind, declaration);
        }
        tokens_.append(t);
    }

    void variable(QJsonObject& t, const Varnode* vn, const PcodeOp* op, int kind, const Symbol* declaration)
    {
        if (vn && vn->isConstant()) { // adresse d'une donnée : &compteur, "texte"
            const bool address = kind == Emit::global_color || (vn->getType() && vn->getType()->getMetatype() == TYPE_PTR) ||
                                 (op && (op->code() == CPUI_PTRSUB || op->code() == CPUI_PTRADD) && kind == Emit::const_color && t.value("s").toString().startsWith(QLatin1Char('"')));
            if (address && vn->getOffset() >= kPage) t.insert("to", jsonNumber(vn->getOffset()));
            return;
        }
        const HighVariable* high = vn && !vn->isAnnotation() ? vn->getHigh() : nullptr;
        const Symbol* symbol = high ? high->getSymbol() : declaration;
        if (kind == Emit::global_color) {
            const SymbolEntry* e = symbol ? symbol->getFirstWholeMap() : nullptr;
            if (e && !e->isDynamic()) t.insert("to", jsonNumber(static_cast<const MapEntry*>(e)->getAddr().getOffset()));
            else if (vn && vn->getSpace() == arch_.getDefaultDataSpace()) t.insert("to", jsonNumber(vn->getOffset()));
        } else if (kind == Emit::var_color || kind == Emit::param_color) {
            t.insert("v", true);
            if (symbol && symbol->getScope() == fd_->getScopeLocal()) {
                auto& place = places_[symbol];
                if (place.isEmpty()) place = placeOf(symbol, vn, *fd_);
                t.insert("p", place);
                if (symbol->getCategory() == Symbol::function_parameter) {
                    t.insert("arg", symbol->getCategoryIndex());
                    if (const auto* map = symbol->getFirstWholeMap(); map && !map->isDynamic()) {
                        const auto& at = static_cast<const MapEntry*>(map)->getAddr();
                        if (at.getSpace()->getName() == "register")
                            t.insert("reg", QString::fromStdString(arch_.translate->getRegisterName(at.getSpace(), at.getOffset(), map->getSize())));
                    }
                }
            }
        }
        if (high || symbol) {
            auto* type = symbol ? symbol->getType() : high->getType();
            t.insert("t", QString::fromStdString(arch_.textOf(type)));
            if (symbol && type->getSize() > 0) t.insert("size", type->getSize());
        }
    }

    void flush()
    {
        lines_.append(QJsonObject{{"indent", indent_}, {"tokens", tokens_}});
        tokens_ = {};
        indent_ = 0;
    }

    Funcdata* fd_;
    LiveArchitecture& arch_;
    QHash<uintm, const PcodeOp*> ops_;
    QHash<uint4, const Varnode*> vars_;
    QHash<uint64_t, const Symbol*> declared_;
    QHash<const Symbol*, QString> places_;
    QJsonArray lines_, tokens_;
    int indent_ = 0;
};

QJsonArray rangesOf(const Funcdata& fd, const Translate& code)
{
    std::map<uint64_t, uint64_t> covered; // début → dernier octet
    // Ghidra peut supprimer l'instruction ENDBR qui précède le premier bloc. L'entrée reste dans
    // la fonction, notamment à l'arrêt où les registres des paramètres sont encore valides.
    const uint64_t entry = fd.getAddress().getOffset();
    covered.emplace(entry, entry);
    const BlockGraph& blocks = fd.getBasicBlocks();
    for (int4 i = 0; i < blocks.getSize(); ++i) {
        const auto* b = static_cast<const BlockBasic*>(blocks.getBlock(i));
        const uint64_t first = b->getStart().getOffset();
        const Address stop = b->getStop();
        uint64_t last = stop.getOffset();
        try {
            last += static_cast<uint64_t>(std::max(1, code.instructionLength(stop))) - 1;
        } catch (const LowlevelError&) {}
        if (last >= first) covered[first] = std::max(covered[first], last);
    }
    QJsonArray out;
    std::optional<std::pair<uint64_t, uint64_t>> current;
    auto keep = [&] {
        if (current) out.append(QJsonArray{jsonNumber(current->first), jsonNumber(current->second)});
    };
    for (const auto& [first, last] : covered) {
        if (current && first <= current->second + 16) { // bourrage d'alignement et blocs supprimés : même fonction
            current->second = std::max(current->second, last);
            continue;
        }
        keep();
        current = {first, last};
    }
    keep();
    return out;
}

// Vérification d'une saisie : déclarations, puis prototype ou type. La réponse décrit ce qui est compris.
QJsonObject checked(const QJsonObject& q, LiveArchitecture& arch, const std::optional<LiveArchitecture::Mistake>& mistake)
{
    QJsonObject answer;
    QJsonArray defined;
    for (const Datatype* t : arch.declared()) defined.append(QJsonArray{QString::fromStdString(t->getDisplayName()), t->getSize()});
    answer.insert("defined", defined);
    if (q.contains(QLatin1String("callPrototype"))) {
        const QString text = arch.prototypes.value(q.value("callPrototype").toString(), q.value("prototype").toString());
        if (text.isEmpty()) return answer;
        const PrototypePieces p = arch.readPrototype(text);
        QJsonArray args;
        for (size_t i = 0; i < p.intypes.size(); ++i)
            args.append(QJsonObject{{"name", i < p.innames.size() ? QString::fromStdString(p.innames[i]) : QString()},
                                    {"type", QString::fromStdString(arch.textOf(p.intypes[i]))}, {"size", p.intypes[i]->getSize()}});
        answer.insert("proto", QJsonObject{{"args", args}, {"ret", QString::fromStdString(arch.textOf(p.outtype))}, {"va", p.firstVarArgSlot >= 0}});
    } else if (const QString text = q.value("prototype").toString(); !text.isEmpty()) {
        arch.readPrototype(text);
    } else if (const QString type = q.value("type").toString(); !type.isEmpty()) {
        const int4 size = arch.readType(type)->getSize(), wanted = q.value("size").toInt();
        answer.insert("size", size);
        if (wanted > 0 && size != wanted) throw Invalid{QStringLiteral("size|%1|%2").arg(size).arg(wanted)};
    } else if (q.contains(QLatin1String("of"))) { // prototype connu d'une fonction
        const Funcdata* fd = arch.scope()->findFunction(Address(arch.getDefaultCodeSpace(), jsonUnsigned(q.value("of"))));
        if (fd) answer.insert("prototype", arch.prototypeText(fd));
    } else if (mistake) {
        answer.insert("error", mistake->error);
        answer.insert("line", mistake->line);
    }
    return answer;
}

QJsonObject decompile(const QJsonObject& q)
{
    const uint64_t start = jsonUnsigned(q.value("at"));
    QJsonObject answer{{"start", jsonNumber(start)}};
    try {
        LiveArchitecture arch(q.value("bits").toInt(64), q.value("windows").toBool());
        AddrSpace* ram = arch.getDefaultCodeSpace();
        const QJsonArray constant = q.value("readonly").toArray();
        for (const QJsonValue& r : constant)
            arch.symboltab->setPropertyRange(Varnode::readonly, Range(ram, jsonUnsigned(r.toArray().at(0)), jsonUnsigned(r.toArray().at(1)) - 1));
        const auto mistake = arch.declare(q.value("types").toString());
        if (q.value("check").toBool()) return checked(q, arch, mistake);
        const Address entry(ram, start);
        Funcdata* fd = arch.scope()->findFunction(entry);
        if (!fd) {
            string name;
            arch.nameFunction(entry, name);
            fd = arch.scope()->addFunction(entry, name)->getFunction();
            arch.scope()->functions.insert(QString::fromStdString(name), start);
        }
        arch.sleigh()->entry = entry;
        arch.sleigh()->otherFunction = [&arch](const Address& a) { return arch.scope()->isOtherFunction(a); };
        // Variables locales connues par les informations de débogage : leur place dans la pile, à partir de l'entrée.
        ScopeLocal* local = fd->getScopeLocal();
        const QJsonArray variables = q.value("locals").toArray();
        for (const QJsonValue& v : variables) {
            const QJsonObject o = v.toObject();
            Datatype* type = arch.typeOf(o.value("type").toString());
            if (!type || type->getMetatype() == TYPE_VOID || type->isIncomplete()) continue;
            const Address at(arch.getStackSpace(), arch.getStackSpace()->wrapOffset(jsonUnsigned(o.value("stack"))));
            try {
                if (local->findOverlap(at, type->getSize())) continue;
                if (MapEntry* e = local->addSymbol(o.value("name").toString().toStdString(), type, at, Address()))
                    local->setAttribute(e->getSymbol(), Varnode::namelock | Varnode::typelock);
            } catch (const LowlevelError&) {}
        }
        const QJsonArray retyped = q.value("variables").toArray();
        for (const QJsonValue& v : retyped) {
            try {
                setVariable(*fd, arch, v.toArray().at(0).toString(), arch.readType(v.toArray().at(1).toString()));
            } catch (const Invalid&) { // type supprimé depuis
            } catch (const LowlevelError&) {}
        }
        Datatype* self = q.contains(QLatin1String("this")) ? arch.typeOf(q.value("this").toString()) : nullptr;
        Action* action = arch.allacts.getCurrent();
        auto perform = [&] {
            action->reset(*fd);
            if (action->perform(*fd) < 0) throw LowlevelError("interrupted");
        };
        perform();
        if (self && setSelf(*fd, arch, self, q.value("thiscall").toBool())) perform();
        if (applyFormats(*fd, arch)) {
            arch.clearAnalysis(fd);
            perform();
        }
        // Étapes internes du moteur, sans intérêt pour qui lit le code.
        for (auto it = arch.commentdb->beginComment(entry); it != arch.commentdb->endComment(entry);) {
            Comment* comment = *it++;
            for (const char* internal : {"replaced with injection", "Restarted to delay deadcode", "which should be unmapped"})
                if (comment->getText().find(internal) != string::npos) {
                    arch.commentdb->deleteComment(comment);
                    break;
                }
        }
        answer.insert("name", QString::fromStdString(fd->getName()));
        answer.insert("prototype", arch.prototypeText(fd));
        if (const QString wanted = q.value("structure").toString(); !wanted.isEmpty()) {
            UsedFields fields(arch);
            for (auto it = fd->beginLoc(); it != fd->endLoc(); ++it) {
                const Symbol* symbol = (*it)->isAnnotation() || (*it)->isConstant() || (*it)->isFree() ? nullptr : (*it)->getHigh()->getSymbol();
                if (symbol && symbol->getScope() == fd->getScopeLocal() && placeOf(symbol, *it, *fd) == wanted) fields.follow(*it, 0);
            }
            if (fields.empty()) answer.insert("error", "unused|");
            answer.insert("structure", fields.text(q.value("structureName").toString()));
            return answer;
        }
        answer.insert("ranges", rangesOf(*fd, *arch.translate));
        std::ostringstream text;
        arch.print->setMarkup(true);
        arch.print->setOutputStream(&text);
        arch.print->docFunction(fd);
        answer.insert("lines", Renderer(fd, arch).lines(text.str()));
    } catch (const LowlevelError& e) {
        answer.insert("error", QString::fromStdString(e.explain));
    } catch (const DecoderError& e) {
        answer.insert("error", QString::fromStdString(e.explain));
    } catch (const Invalid& e) {
        answer.insert("error", e.error);
    } catch (const std::exception& e) {
        answer.insert("error", QString::fromUtf8(e.what()));
    }
    return answer;
}
} // namespace

int runDecompilerProcess()
{
    try {
        // Ce que fait startDecompilerLibrary, dont l'en-tête amène la console de Ghidra.
        AttributeId::initialize();
        ElementId::initialize();
        CapabilityPoint::initializeAll();
        ArchitectureCapability::sortCapabilities();
        for (;;) {
            const QJsonObject q = readEngineLine();
            writeEngineLine(q.contains(QLatin1String("functions")) ? identifyFunctions(q) : q.contains(QLatin1String("emulate")) ? emulate(q)
                           : q.contains(QLatin1String("solve"))   ? solveInput(q)
                                                                    : decompile(q));
        }
    } catch (const EngineClosed&) {
        return 0;
    }
}
