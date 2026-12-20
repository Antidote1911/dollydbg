#include "decompilerfacts.h"

#include "noreturn.hpp"

#include "analysis.hpp"
#include "sourcelines.hpp"
#include "symbols.hpp"
#include "workspace.h"

#include <QFile>
#include <QJsonArray>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>

using namespace cm;

namespace {
qint64 number(uint64_t v) { return static_cast<qint64>(v); }

// Variante choisie au chargement par la glibc : __strcmp_avx2 → strcmp.
QString publicName(const QString& name)
{
    static const QRegularExpression variant(QStringLiteral("^_*(\\w+?)_(avx512|avx2|avx|evex512|evex|sse2|sse4|sse42|ssse3|erms|generic|fma4?|c)(_\\w+)?$"));
    const auto m = variant.match(name);
    return m.hasMatch() && name.startsWith(QLatin1String("__")) ? m.captured(1) : name;
}

QString withoutArguments(const QString& name)
{
    // « ns::f(int) const » → « ns::f » ; operator() garde ses parenthèses.
    const qsizetype from = name.indexOf(QLatin1String("operator()"));
    const qsizetype open = name.indexOf(QLatin1Char('('), from >= 0 ? from + 10 : 1);
    QString out = open > 0 ? name.left(open).trimmed() : name;
    if (out.endsWith(QLatin1String(" const")) && !out.contains(QLatin1String("operator"))) out.chop(6); // « vector::begin const »
    return out;
}

// Nom décodé sans le préfixe de classe. Un nom encore qualifié est ambigu (espace de noms, fonction statique…).
std::optional<QStringList> argumentsFromName(const QString& full)
{
    const qsizetype open = full.indexOf(QLatin1Char('('));
    if (open <= 0 || !full.endsWith(QLatin1Char(')')) || full.left(open).contains(QLatin1String("::")) || full.left(open).contains(QLatin1Char('<')) ||
        full.left(open).contains(QLatin1Char(' ')))
        return std::nullopt;
    const QString inner = full.mid(open + 1, full.size() - open - 2);
    QStringList out;
    int depth = 0;
    QString current;
    for (const QChar c : inner) {
        if (c == QLatin1Char('(') || c == QLatin1Char('<') || c == QLatin1Char('[')) ++depth;
        if (c == QLatin1Char(')') || c == QLatin1Char('>') || c == QLatin1Char(']')) --depth;
        if (c == QLatin1Char(',') && depth == 0) out << current.trimmed(), current.clear();
        else current += c;
    }
    if (depth != 0) return std::nullopt;
    if (!current.trimmed().isEmpty() && current.trimmed() != QLatin1String("void")) out << current.trimmed();
    return out;
}

QString tableSuffix(int64_t offset) { return offset ? QStringLiteral("::vtable_0x%1").arg(offset, 0, 16) : QStringLiteral("::vtable"); }

QString identifier(QString text)
{
    for (QChar& c : text)
        if (!c.isLetterOrNumber() || c.unicode() > 127) c = QLatin1Char('_');
    return text.left(24);
}
} // namespace

const MemoryRegion* DecompilerFacts::regionAt(uint64_t at) const
{
    const auto it = std::upper_bound(regions_.begin(), regions_.end(), at, [](uint64_t a, const MemoryRegion& r) { return a < r.base; });
    return it != regions_.begin() && at < std::prev(it)->end() ? &*std::prev(it) : nullptr;
}

std::optional<uint64_t> DecompilerFacts::functionStart(uint64_t address) const
{
    // L'analyse délimite les fonctions ; un symbole sans taille, lui, couvre jusqu'au suivant.
    std::optional<uint64_t> found;
    if (const auto analysis = ws_.analysis(address))
        if (const AnalyzedFunction* f = analysis->functionAt(address)) found = f->start;
    if (const auto hit = ws_.symbols()->lookup(address); hit && (hit->size == 0 || hit->offset < hit->size) && (!found || hit->start > *found)) found = hit->start;
    if (!found)
        for (const auto& [start, end] : ws_.symbols()->unwindFunctions(address))
            if (address >= start && address < end) found = start;
    if (found && QString::fromStdString(ws_.symbols()->lookup(*found).value_or(SymbolHit{}).name).contains(QLatin1String(".cold"))) {
        // Partie rare d'une fonction, rangée à part par GCC : « f.cold » se lit dans f.
        const QString whole = QString::fromStdString(ws_.symbols()->lookup(*found)->name);
        const QString name = whole.left(whole.indexOf(QLatin1String(" [clone .cold"))).section(QLatin1String(".cold"), 0, 0);
        for (const FunctionSymbol& f : ws_.symbols()->moduleFunctions(address))
            if (QString::fromStdString(f.name) == name) return f.start;
    }
    return found;
}

void DecompilerFacts::prepare(uint64_t start)
{
    Process& proc = ws_.process();
    start_ = start;
    is64_ = proc.codeIs64(start);
    const auto module = proc.moduleAt(start);
#ifdef _WIN32
    windows_ = true;
#else
    uint8_t magic[2] = {};
    windows_ = module && proc.read(module->base, magic, 2) == 2 && magic[0] == 'M' && magic[1] == 'Z';
#endif
    regions_ = proc.regions();
    std::sort(regions_.begin(), regions_.end(), [](const auto& a, const auto& b) { return a.base < b.base; });
}

QJsonObject DecompilerFacts::callSignature(uint64_t start)
{
    prepare(start);
    const auto item = symbol(start);
    return item.value("kind").toString() == QLatin1String("function") ? item : QJsonObject{};
}

QJsonObject DecompilerFacts::query(uint64_t start)
{
    prepare(start);
    QJsonArray constant, locals;
    for (const MemoryRegion& r : regions_)
        if (r.readable && !r.writable) constant.append(QJsonArray{number(r.base), number(r.end())});
    if (const auto info = ws_.sources()->functionInfo(start))
        for (const DebugVariable& v : info->locals)
            locals.append(QJsonObject{{"name", QString::fromStdString(v.name)}, {"type", QString::fromStdString(v.type)}, {"stack", number(static_cast<uint64_t>(v.place))}});
    typed_.clear();
    const auto& given = ws_.addressTypes();
    for (auto it = given.cbegin(); it != given.cend(); ++it)
        if (const auto at = ws_.resolve(it.key()))
            if (const MemoryRegion* r = regionAt(*at); r && !r->executable) typed_[*at] = it.value();
    QJsonArray variables;
    const auto types = ws_.localTypes(start);
    for (auto it = types.cbegin(); it != types.cend(); ++it) variables.append(QJsonArray{it.key(), it.value()});
    QJsonObject out{{"at", number(start)}, {"bits", is64_ ? 64 : 32}, {"windows", windows_}, {"readonly", constant}, {"locals", locals},
                    {"types", ws_.programTypes()}, {"variables", variables}};
    // Méthode virtuelle d'une classe connue par ses informations de type : son premier argument est l'objet.
    if (const auto analysis = ws_.analysis(start); analysis && ws_.typeAt(start).isEmpty() && !ws_.sources()->functionInfo(start))
        if (const CppClass* c = analysis->classOfMethod(start)) {
            out.insert("this", QString::fromStdString(c->name) + QLatin1String(" *"));
            uint8_t magic[2] = {};
            // Visual C++ en 32 bits passe l'objet dans ecx ; GCC, sur la pile, sauf sous Windows.
            if (!is64_ && windows_ && ws_.process().read(analysis->module.base, magic, 2) == 2) out.insert("thiscall", true);
        }
    return out;
}

QJsonObject DecompilerFacts::answer(const QJsonObject& question)
{
    const QString need = question.value("need").toString();
    const auto at = static_cast<uint64_t>(question.value("at").toInteger());
    if (need == QLatin1String("bytes")) return bytes(at, static_cast<uint64_t>(question.value("size").toInteger()));
    if (need == QLatin1String("symbol")) return question.contains(QLatin1String("beyond")) ? data(at, true) : symbol(at);
    if (need == QLatin1String("type")) return type(question.value("name").toString());
    return {};
}

QJsonObject DecompilerFacts::bytes(uint64_t at, uint64_t size) const
{
    if (size == 0 || size > (1u << 20)) return {};
    QByteArray out(static_cast<qsizetype>(size), '\0'); // lu comme le CPU : les points d'arrêt n'y sont pas
    if (ws_.process().read(at, out.data(), size) == 0) return {};
    return {{"bytes", QString::fromLatin1(out.toBase64())}};
}

std::optional<QString> DecompilerFacts::importStub(uint64_t at) const
{
    uint8_t code[16] = {};
    if (ws_.process().read(at, code, sizeof code) < 10) return std::nullopt;
    size_t p = 0;
    if (code[0] == 0xF3 && code[1] == 0x0F && code[2] == 0x1E && (code[3] == 0xFA || code[3] == 0xFB)) p = 4; // endbr
    if (code[p] == 0xF2) ++p;                                                                                 // bnd
    if (code[p] == 0x48) ++p;                                                                                 // rex.W jmp
    if (code[p] != 0xFF || code[p + 1] != 0x25) return std::nullopt;
    int32_t disp = 0;
    std::memcpy(&disp, code + p + 2, 4);
    const uint64_t slot = is64_ ? at + p + 6 + static_cast<uint64_t>(static_cast<int64_t>(disp)) : static_cast<uint32_t>(disp);
    const auto name = ws_.symbols()->importAt(slot);
    return name ? std::optional(QString::fromStdString(*name)) : std::nullopt;
}

QJsonObject DecompilerFacts::symbol(uint64_t at)
{
    const MemoryRegion* region = regionAt(at);
    if (!region) return {};
    if (const auto slot = ws_.symbols()->importAt(at)) {
        uint64_t to = 0;
        ws_.process().read(at, &to, is64_ ? 8 : 4);
        const QString name = QString::fromStdString(*slot);
        const MemoryRegion* target = regionAt(to);
        if (!target || !target->executable) return data(at); // variable importée, ou case pas encore remplie
        imports_.insert(to, name);
        return {{"kind", "import"}, {"name", name}, {"to", number(to)}};
    }
    if (!region->executable) return data(at);
    if (const auto it = imports_.constFind(at); it != imports_.cend()) return function(at, *it, *it, true);
    if (const auto stub = importStub(at)) return function(at, *stub, *stub, true);
    const auto hit = ws_.symbols()->lookup(at);
    if (hit && hit->offset == 0 && hit->name.ends_with("@plt")) { // relais de la PLT adressé par ebx
        const QString name = QString::fromStdString(hit->name).chopped(4);
        return function(at, name, name, true);
    }
    const auto analysis = ws_.analysis(at);
    const AnalyzedFunction* known = analysis ? analysis->functionAt(at) : nullptr;
    const QString label = ws_.labelAt(at);
    if ((hit && hit->offset == 0) || at == start_ || !label.isEmpty()) {
        QString raw = hit && hit->offset == 0 ? QString::fromStdString(hit->name) : QString();
        QString name = label;
        const bool library = known && known->start == at && !known->library.empty();
        if (library && raw.contains(QLatin1String(" / "))) { // plusieurs noms pour le même code
            if (name.isEmpty()) name = QString::fromStdString(known->shortName).replace(QLatin1Char('/'), QLatin1String("_or_"));
            raw.clear();
        }
        if (name.isEmpty() && !raw.isEmpty()) name = withoutArguments(publicName(QString::fromStdString(hit->shortName)));
        if (name.isEmpty() && known && known->start == at) name = QString::fromStdString(known->displayName());
        return function(at, name, raw, false, library);
    }
    if (known && known->start == at) return function(at, QString::fromStdString(known->displayName()), {}, false);
    return {};
}

QJsonObject DecompilerFacts::function(uint64_t at, const QString& name, const QString& raw, bool imported, bool library)
{
    const QString plain = publicName(withoutArguments(raw.isEmpty() ? name : raw));
    QJsonObject o{{"kind", "function"}, {"name", imported ? plain : name}, {"raw", plain}};
    if (raw.contains(QLatin1String(".cold"))) o.insert("part", true);
    QJsonObject proto = prototype(at, plain, raw, imported || library);
    if (neverReturns(plain.toStdString())) proto.insert("noreturn", true);
    if (!proto.isEmpty()) o.insert("proto", proto);
    return o;
}

QJsonObject DecompilerFacts::prototype(uint64_t at, const QString& name, const QString& raw, bool known)
{
    if (const QString own = ws_.typeAt(at); !own.isEmpty()) return {{"c", own}};
    // Copie spécialisée par GCC (arguments retirés) : sa signature n'est plus celle du source.
    const bool altered = raw.contains(QLatin1String("constprop")) || raw.contains(QLatin1String(".isra"));
    if (!altered)
        if (const auto info = ws_.sources()->functionInfo(at)) {
            QJsonArray args;
            for (const DebugVariable& p : info->parameters)
                args.append(QJsonObject{{"type", QString::fromStdString(p.type)}, {"name", QString::fromStdString(p.name)}, {"size", static_cast<int>(p.size)}});
            return {{"ret", QString::fromStdString(info->returnType)}, {"args", args}, {"va", info->variadic}, {"noreturn", info->noReturn},
                    {"model", QString::fromStdString(info->convention)}};
        }
    if (altered) return {};
    if (name.startsWith(QLatin1String("operator new"))) return {{"ret", "void*"}, {"args", QJsonArray{QJsonObject{{"type", "size_t"}, {"name", "size"}}}}};
    if (name.startsWith(QLatin1String("operator delete"))) return {{"ret", "void"}, {"args", QJsonArray{QJsonObject{{"type", "void*"}, {"name", "block"}}}}};
    // Une fonction du programme peut porter le nom d'une fonction connue (« send », « search ») : la table ne vaut que
    // pour un autre module, une libc incorporée ou un nom réservé.
    const auto here = ws_.process().moduleAt(start_), there = ws_.process().moduleAt(at);
    bool trusted = known || name.startsWith(QLatin1String("__")) || !here || !there || here->base != there->base;
    if (!trusted)
        if (const auto libc = ws_.symbols()->addressOf("__libc_start_main")) trusted = *libc >= there->base && *libc < there->end();
    if (trusted) {
        const Library& lib = library(windows_, is64_);
        QByteArray key = name.toLatin1();
        if (key.startsWith("__mingw_")) key = key.mid(8); // printf et autres, réécrites par MinGW
        auto it = lib.functions.constFind(key);
        if (it == lib.functions.cend() && !is64_ && windows_) { // _CreateFileW@28
            if (const qsizetype size = key.indexOf('@'); size > 0) key = key.left(size);
            if (key.startsWith('_') && !lib.functions.contains(key)) key = key.mid(1);
            it = lib.functions.constFind(key);
        }
        if (it != lib.functions.cend()) return libraryPrototype(*it);
    }
    // Une méthode virtuelle ou un constructeur identifié par l’analyse a un premier
    // argument implicite. Ne jamais le supposer d’après la seule présence de « :: ».
    QString signature = raw, owner;
    if (raw.contains(QLatin1String("::"))) {
        const auto analysis = ws_.analysis(at);
        if (const auto* c = analysis ? analysis->classOfMethod(at) : nullptr) {
            owner = QString::fromStdString(c->name);
            const auto prefix = owner + QLatin1String("::");
            if (!raw.startsWith(prefix)) return {};
            signature = raw.mid(prefix.size());
            const auto end = signature.lastIndexOf(QLatin1Char(')'));
            if (end < 0) return {};
            const auto qualifiers = signature.mid(end + 1).simplified().split(QLatin1Char(' '), Qt::SkipEmptyParts);
            for (const auto& word : qualifiers)
                if (word != "const" && word != "volatile" && word != "&" && word != "&&" && word != "noexcept") return {};
            signature.truncate(end + 1);
        }
    }
    if (const auto args = argumentsFromName(signature)) {
        QJsonArray list;
        if (!owner.isEmpty()) list.append(QJsonObject{{"type", owner + " *"}, {"name", "this"}});
        bool variadic = false;
        for (const QString& a : *args) {
            if (a == QLatin1String("...")) variadic = true;
            else list.append(QJsonObject{{"type", a}});
        }
        QJsonObject proto{{"args", list}, {"va", variadic}};
        if (!owner.isEmpty() && windows_ && !is64_ && !variadic) proto.insert("model", "__thiscall");
        return proto;
    }
    return {};
}

// Texte lisible dans une zone qui ne s'écrit pas, que l'analyse n'a pas relevé (référence qu'elle n'a pas suivie).
std::optional<QString> DecompilerFacts::constantText(uint64_t at) const
{
    const MemoryRegion* region = regionAt(at);
    if (!region || region->writable || ws_.symbols()->variableAt(at)) return std::nullopt;
    char raw[512] = {};
    const auto size = static_cast<size_t>(std::min<uint64_t>(sizeof raw - 1, region->end() - at));
    if (ws_.process().read(at, raw, size) != size) return std::nullopt;
    const QByteArrayView view(raw, static_cast<qsizetype>(strnlen(raw, sizeof raw)));
    if (view.size() < 4 || view.size() >= static_cast<qsizetype>(size) || !view.isValidUtf8()) return std::nullopt;
    const QString text = QString::fromUtf8(view);
    if (std::any_of(text.begin(), text.end(), [](QChar c) { return !c.isPrint() && !c.isSpace(); })) return std::nullopt;
    return text;
}

QJsonObject DecompilerFacts::data(uint64_t at, bool guess)
{
    const QString label = ws_.labelAt(at);
    if (auto it = typed_.upper_bound(at); !guess && it != typed_.begin() && at - (--it)->first < (1u << 20)) { // le moteur sait jusqu'où va le type
        const uint64_t start = it->first;
        const auto known = ws_.symbols()->variableAt(start);
        const QString own = ws_.labelAt(start);
        return {{"kind", "data"}, {"name", own.isEmpty() && known && known->offset == 0 ? QString::fromStdString(known->shortName) : own}, {"type", it->second},
                {"start", number(start)}, {"own", true}};
    }
    if (const auto v = ws_.sources()->globalInfo(at)) {
        const auto start = static_cast<uint64_t>(v->place);
        const QString own = start == at ? label : ws_.labelAt(start);
        return {{"kind", "data"}, {"name", own.isEmpty() ? QString::fromStdString(v->name) : own}, {"type", QString::fromStdString(v->type)}, {"start", number(start)},
                {"size", static_cast<int>(v->size)}};
    }
    const auto analysis = ws_.analysis(at);
    if (!guess && analysis)
        if (const auto [c, t] = analysis->classTableAt(at); t && !t->methods.empty()) {
            const QString name = QString::fromStdString(c->name) + tableSuffix(t->offset);
            return {{"kind", "data"}, {"name", label.isEmpty() ? name : label}, {"type", name}, {"start", number(at)},
                    {"size", static_cast<int>(t->methods.size() * (is64_ ? 8 : 4))}};
        }
    if (const FoundString* s = analysis ? analysis->stringAt(at) : nullptr; s && s->address <= at && s->length > 0) {
        const uint32_t unit = s->wide ? 2 : 1;
        const uint32_t count = s->length / unit + 1;
        const QString type = QStringLiteral("%1[%2]").arg(s->wide ? (windows_ ? QStringLiteral("wchar_t") : QStringLiteral("char16_t")) : QStringLiteral("char")).arg(count);
        return {{"kind", "data"}, {"name", label.isEmpty() ? QStringLiteral("s_") + identifier(QString::fromStdString(s->text)) : label}, {"type", type},
                {"start", number(s->address)}, {"size", static_cast<int>(count * unit)}};
    }
    const DataTable* table = analysis ? analysis->dataTableAt(at) : nullptr;
    if (!table)
        if (const auto text = constantText(at))
            return {{"kind", "data"}, {"name", label.isEmpty() ? QStringLiteral("s_") + identifier(*text) : label},
                    {"type", QStringLiteral("char[%1]").arg(text->toUtf8().size() + 1)}, {"start", number(at)}, {"size", static_cast<int>(text->toUtf8().size() + 1)}};
    auto elements = [&](uint64_t size) -> QString {
        const int element = table && table->elementSize > 1 ? table->elementSize : size % 4 == 0 ? 4 : 1;
        return size % static_cast<uint64_t>(element) ? QString() : QStringLiteral("undefined%1[%2]").arg(element).arg(size / static_cast<uint64_t>(element));
    };
    if (const auto hit = ws_.symbols()->variableAt(at); hit && hit->size) {
        const QString name = label.isEmpty() || hit->offset ? QString::fromStdString(hit->shortName) : label;
        const bool scalar = hit->size == 1 || hit->size == 2 || hit->size == 4 || hit->size == 8;
        if (hit->size > (1u << 24)) return {};
        return {{"kind", "data"}, {"name", name}, {"type", scalar ? QString() : elements(hit->size)}, {"start", number(hit->start)}, {"size", static_cast<int>(hit->size)}};
    }
    if (table && table->count > 1 && table->elementSize > 1) {
        const uint64_t size = uint64_t(table->elementSize) * table->count;
        return {{"kind", "data"}, {"name", label.isEmpty() ? QStringLiteral("table_%1").arg(at, 0, 16) : label}, {"type", elements(size)}, {"start", number(at)},
                {"size", static_cast<int>(size)}};
    }
    return {};
}

// ------------------------------------------------------------------ types
// Classe C++ connue par sa RTTI ou table des méthodes virtuelles (« Player::vtable »).
// Les champs déduits gardent leur largeur sans présumer du type, du signe ou du nom d’origine.
QJsonObject DecompilerFacts::classType(const QString& name) const
{
    const auto analysis = ws_.analysis(start_);
    if (!analysis) return {};
    const int pointer = is64_ ? 8 : 4;
    const qsizetype mark = name.lastIndexOf(QLatin1String("::vtable"));
    const CppClass* c = analysis->classNamed((mark > 0 ? name.left(mark) : name).toStdString());
    if (!c) return {};
    QJsonArray fields;
    if (mark > 0) {
        for (const CppClass::Table& t : c->tables) {
            if (name.mid(mark) != tableSuffix(t.offset)) continue;
            for (size_t i = 0; i < t.methods.size(); ++i) {
                QString method = i < t.names.size() ? QString::fromStdString(t.names[i]) : QString();
                if (method == QLatin1String("~")) method = QStringLiteral("destroy");
                if (method == QLatin1String("~delete")) method = QStringLiteral("destroy_delete");
                if (!method.isEmpty()) fields.append(QJsonObject{{"name", method}, {"type", "code*"}, {"at", static_cast<int>(i) * pointer}, {"size", pointer}});
            }
            return {{"kind", "struct"}, {"size", static_cast<int>(t.methods.size()) * pointer}, {"fields", fields}};
        }
        return {};
    }
    constexpr int kUnknownSize = 0x1000; // de quoi désigner les champs par leur place
    int last = -1, end = pointer;
    for (const CppClass::Table& t : c->tables) {
        if (t.offset == last || t.methods.empty()) continue;
        last = static_cast<int>(t.offset);
        end = last + pointer;
        fields.append(QJsonObject{{"name", last ? QStringLiteral("vtable_0x%1").arg(last, 0, 16) : QStringLiteral("vtable")},
                                  {"type", name + tableSuffix(t.offset) + QLatin1String(" *")}, {"at", last}, {"size", pointer}});
    }
    for (const auto& f : c->fields)
        fields.append(QJsonObject{{"name", QString::fromStdString(f.name())}, {"at", int(f.offset)}, {"size", int(f.size)}});
    if (fields.isEmpty()) return {};
    return {{"kind", "struct"}, {"size", std::max(end, c->size ? static_cast<int>(c->size) : kUnknownSize)}, {"fields", fields}};
}

QJsonObject DecompilerFacts::type(const QString& name)
{
    const std::string id = name.toStdString();
    if (const auto t = ws_.sources()->typeInfo(start_, id)) {
        QJsonObject o{{"size", static_cast<qint64>(t->size)}};
        switch (t->kind) {
        case DebugType::Kind::Typedef: return {{"kind", "typedef"}, {"to", QString::fromStdString(t->target)}};
        case DebugType::Kind::Enum: {
            QJsonArray values;
            for (const auto& [n, v] : t->values) values.append(QJsonArray{QString::fromStdString(n), static_cast<qint64>(v)});
            o.insert("kind", "enum");
            o.insert("values", values);
            return o;
        }
        default: break;
        }
        QJsonArray fields;
        for (const DebugType::Field& f : t->fields)
            fields.append(QJsonObject{{"name", QString::fromStdString(f.name)}, {"type", QString::fromStdString(f.type)}, {"at", static_cast<qint64>(f.offset)}, {"size", static_cast<qint64>(f.size)},
                                      {"first", f.bits.first}, {"bits", f.bits.width}});
        o.insert("kind", t->kind == DebugType::Kind::Union ? "union" : "struct");
        o.insert("fields", fields);
        return o;
    }
    if (const QJsonObject c = classType(name); !c.isEmpty()) return c;
    const Library& lib = library(windows_, is64_);
    const auto it = lib.types.constFind(name.toLatin1());
    return it == lib.types.cend() ? QJsonObject() : libraryType(*it);
}

const DecompilerFacts::Library& DecompilerFacts::library(bool windows, bool is64)
{
    static Library libraries[2][2];
    Library& lib = libraries[windows][is64];
    if (lib.text.isEmpty()) {
        QFile f(QStringLiteral(":/decompiler/%1%2.txt").arg(windows ? QStringLiteral("windows") : QStringLiteral("linux")).arg(is64 ? 64 : 32));
        if (f.open(QIODevice::ReadOnly)) lib.text = f.readAll();
        const QByteArrayView all(lib.text);
        for (qsizetype from = 0; from < all.size();) {
            qsizetype end = all.indexOf('\n', from);
            if (end < 0) end = all.size();
            const QByteArrayView line = all.sliced(from, end - from);
            const qsizetype name = line.indexOf('\t', 2);
            if (name > 2) (line.front() == 'F' ? lib.functions : lib.types).insert(line.sliced(2, name - 2).toByteArray(), line);
            from = end + 1;
        }
    }
    return lib;
}

QJsonObject DecompilerFacts::libraryPrototype(QByteArrayView line)
{
    const QStringList f = QString::fromLatin1(line).split(QLatin1Char('\t'));
    if (f.size() < 4) return {};
    QJsonArray args;
    for (qsizetype i = 4; i + 1 < f.size(); i += 2) args.append(QJsonObject{{"type", f[i]}, {"name", f[i + 1]}});
    return {{"ret", f[2]}, {"args", args}, {"va", f[3].contains(QLatin1Char('v'))}, {"model", f[3].contains(QLatin1Char('s')) ? "__stdcall" : ""}};
}

QJsonObject DecompilerFacts::libraryType(QByteArrayView line)
{
    const QStringList f = QString::fromLatin1(line).split(QLatin1Char('\t'));
    if (f.size() < 3) return {};
    if (f[0] == QLatin1String("T")) return {{"kind", "typedef"}, {"to", f[2]}};
    QJsonArray list;
    if (f[0] == QLatin1String("E")) {
        for (qsizetype i = 3; i + 1 < f.size(); i += 2) list.append(QJsonArray{f[i + 1], f[i].toLongLong()});
        return {{"kind", "enum"}, {"size", f[2].toInt()}, {"values", list}};
    }
    for (qsizetype i = 3; i + 3 < f.size(); i += 4) list.append(QJsonObject{{"at", f[i].toInt()}, {"size", f[i + 1].toInt()}, {"type", f[i + 2]}, {"name", f[i + 3]}});
    return {{"kind", f[0] == QLatin1String("U") ? "union" : "struct"}, {"size", f[2].toInt()}, {"fields", list}};
}
