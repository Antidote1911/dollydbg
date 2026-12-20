#include "watchexpression.h"

#include "callstack.hpp"
#include "debugger.hpp"
#include "expression.hpp"
#include "i18n.hpp"
#include "process.hpp"
#include "symbols.hpp"
#include "valuepreview.h"
#include "workspace.h"

#include <QCoreApplication>
#include <QHash>
#include <QRegularExpression>
#include <QStringList>

#include <algorithm>
#include <cstring>

using namespace cm;

namespace {
QString tr(const char* text) { return QCoreApplication::translate("WatchEvaluator", text); }

// « [rbx+10] » : l'expression entière est le contenu d'une adresse. Renvoie cette adresse (« rbx+10 »).
std::optional<QString> addressPart(const QString& expression)
{
    if (!expression.startsWith(QLatin1Char('[')) || !expression.endsWith(QLatin1Char(']'))) return std::nullopt;
    int depth = 0;
    for (qsizetype i = 0; i < expression.size(); ++i) {
        if (expression[i] == QLatin1Char('[')) ++depth;
        else if (expression[i] == QLatin1Char(']') && --depth == 0 && i + 1 < expression.size()) return std::nullopt; // [a]+[b]
    }
    return expression.mid(1, expression.size() - 2);
}

QString hexNumber(uint64_t v) { return QStringLiteral("0x") + QString::number(v, 16).toUpper(); }

bool isName(const QString& s)
{
    static const QRegularExpression name(QStringLiteral("^[A-Za-z_$][\\w$]*$"));
    return name.match(s).hasMatch();
}

constexpr size_t kMostText = 64;
constexpr int kMostItems = 16;
} // namespace

// Place ou valeur d'un morceau d'expression, avec son type. Sans place, elle est dans 'value' (registre, calcul).
struct WatchEvaluator::Term {
    std::optional<uint64_t> place;
    uint64_t value = 0;
    QString type; // vide : inconnu
    uint32_t size = 0;
    uint64_t types = 0; // module qui décrit le type
    bool bitField = false;
    std::span<const uint8_t> bytes{}; // vue sur la variable reconstruite dans locals_
    std::span<const uint8_t> known{};
};

// Accès à la C : joueur->vie, monde.joueurs[2]->nom, *p, &x, ((Player*)rdi)->vie.
class PathParser {
public:
    using Term = WatchEvaluator::Term;
    PathParser(WatchEvaluator& owner, const QString& text, const SymbolMap& registers)
        : owner_(owner), proc_(owner.ws_.process()), text_(text), registers_(registers), word_(proc_.is64Bit() ? 8 : 4) {}

    // Vide, et error() vide : ce n'est pas un accès à la C, l'expression est à lire autrement.
    std::optional<Term> parse()
    {
        auto t = unary();
        skip();
        if (t && at_ < text_.size()) {
            if (arrow_) fail(tr("suite non comprise : %1").arg(text_.mid(at_)));
            return std::nullopt;
        }
        if (t && !operators_) return std::nullopt;
        return t;
    }
    const QString& error() const { return error_; }

private:
    std::nullopt_t fail(const QString& why)
    {
        if (error_.isEmpty()) error_ = why;
        return std::nullopt;
    }
    void skip()
    {
        while (at_ < text_.size() && text_[at_].isSpace()) ++at_;
    }
    bool take(QLatin1String s)
    {
        skip();
        if (!QStringView(text_).mid(at_).startsWith(s)) return false;
        at_ += s.size();
        return true;
    }
    // Contenu jusqu'à la fermeture du crochet ou de la parenthèse déjà ouverts.
    std::optional<QString> inside(char open, char close)
    {
        int depth = 1;
        for (qsizetype i = at_; i < text_.size(); ++i) {
            if (text_[i] == QLatin1Char(open)) ++depth;
            else if (text_[i] == QLatin1Char(close) && --depth == 0) {
                const QString content = text_.mid(at_, i - at_).trimmed();
                at_ = i + 1;
                return content;
            }
        }
        return std::nullopt;
    }
    std::optional<QString> identifier()
    {
        static const QRegularExpression name(QStringLiteral("\\G[A-Za-z_$][\\w$]*(?:::[A-Za-z_$~][\\w$]*)*"));
        skip();
        const auto m = name.match(text_, at_);
        if (!m.hasMatch()) return std::nullopt;
        at_ = m.capturedEnd();
        return m.captured();
    }

    // Type sans qualificatifs ni typedef.
    QString plain(QString type, uint64_t types) const
    {
        static const QRegularExpression qualifiers(QStringLiteral("\\b(const|volatile|restrict|struct|class|union|enum)\\b\\s*"));
        for (int i = 0; i < 12; ++i) {
            type = type.remove(qualifiers).trimmed();
            if (type.isEmpty() || type.endsWith(QLatin1Char('*')) || type.endsWith(QLatin1Char('&')) || type.endsWith(QLatin1Char(']'))) break;
            const auto t = owner_.ws_.sources()->typeInfo(types, type.toStdString());
            if (!t || t->kind != DebugType::Kind::Typedef || QString::fromStdString(t->target) == type) break;
            type = QString::fromStdString(t->target);
        }
        return type;
    }
    // « int[2][3] » → 2 et « int[3] ».
    static std::optional<std::pair<uint32_t, QString>> arrayOf(const QString& type)
    {
        static const QRegularExpression array(QStringLiteral("\\[(\\d+)\\](?=(?:\\[\\d+\\])*$)"));
        const auto m = array.match(type);
        if (!m.hasMatch()) return std::nullopt;
        QString element = type;
        element.remove(m.capturedStart(), m.capturedLength());
        return std::pair{m.captured(1).toUInt(), element.trimmed()};
    }
    uint32_t sizeOf(const QString& written, uint64_t types) const
    {
        const QString type = plain(written, types);
        if (type.endsWith(QLatin1Char('*')) || type.endsWith(QLatin1Char('&'))) return word_;
        if (const auto a = arrayOf(type)) return a->first * sizeOf(a->second, types);
        if (const auto t = owner_.ws_.sources()->typeInfo(types, type.toStdString())) return static_cast<uint32_t>(t->size);
        static const QHash<QString, uint32_t> sizes{
            {"char", 1}, {"signed char", 1}, {"unsigned char", 1}, {"bool", 1}, {"_Bool", 1}, {"char8_t", 1}, {"i8", 1}, {"u8", 1},
            {"short", 2}, {"unsigned short", 2}, {"char16_t", 2}, {"i16", 2}, {"u16", 2},
            {"int", 4}, {"unsigned int", 4}, {"unsigned", 4}, {"float", 4}, {"char32_t", 4}, {"i32", 4}, {"u32", 4}, {"f32", 4},
            {"long long", 8}, {"unsigned long long", 8}, {"double", 8}, {"i64", 8}, {"u64", 8}, {"f64", 8},
        };
        if (const auto it = sizes.constFind(type); it != sizes.cend()) return *it;
        const bool windows = [&] {
            uint8_t mz[2] = {};
            const auto m = proc_.moduleAt(types);
            return m && proc_.readExact(m->base, mz, 2) && mz[0] == 'M' && mz[1] == 'Z';
        }();
        if (type == QLatin1String("wchar_t")) return windows ? 2 : 4;
        if (type == QLatin1String("long") || type == QLatin1String("unsigned long")) return windows ? 4 : word_;
        return 0;
    }

    std::optional<uint64_t> number(const Term& t)
    {
        if (!t.place && t.bytes.empty()) return t.value;
        if (!t.known.empty()) return fail(tr("(indisponible ici)"));
        uint64_t raw = 0;
        const uint32_t size = t.size ? t.size : word_;
        if (size > 8) return fail(tr("%1 n'est pas un nombre").arg(t.type));
        if (!t.bytes.empty()) {
            if (size > t.bytes.size()) return fail(tr("(indisponible ici)"));
            std::memcpy(&raw, t.bytes.data(), size);
        } else if (proc_.read(*t.place, &raw, size) != size) return fail(tr("Mémoire illisible en %1").arg(hexNumber(*t.place)));
        const QString type = plain(t.type, t.types);
        if (size < 8 && (type == QLatin1String("int") || type == QLatin1String("short") || type == QLatin1String("signed char") || type == QLatin1String("long")))
            return static_cast<uint64_t>(static_cast<int64_t>(raw << (64 - 8 * size)) >> (64 - 8 * size));
        return raw;
    }
    // Objet désigné par un pointeur ou une référence ; tableau : son premier élément.
    std::optional<Term> target(const Term& t)
    {
        const QString type = plain(t.type, t.types);
        if (type.isEmpty()) return fail(tr("type inconnu : précisez-le, par exemple ((Type*)rdi)->champ"));
        if (const auto a = arrayOf(type)) {
            if (!t.place && t.bytes.empty()) return fail(tr("(indisponible ici)"));
            return Term{t.place, 0, a->second, a->first && t.size ? t.size / a->first : sizeOf(a->second, t.types), t.types, false, t.bytes};
        }
        if (!type.endsWith(QLatin1Char('*')) && !type.endsWith(QLatin1Char('&'))) return fail(tr("%1 n'est pas un pointeur").arg(t.type));
        const auto address = number(t);
        if (!address) return std::nullopt;
        if (!*address) return fail(tr("pointeur nul"));
        const QString pointed = type.chopped(1).trimmed();
        return Term{address, 0, pointed, sizeOf(pointed, t.types), t.types};
    }
    std::optional<Term> withoutReference(std::optional<Term> t)
    {
        return t && plain(t->type, t->types).endsWith(QLatin1Char('&')) ? target(*t) : t;
    }
    // Membre d'une structure, aussi dans ses classes de base (« super_… ») et ses unions sans nom (« field_… »).
    std::optional<DebugType::Field> field(const QString& type, uint64_t types, const std::string& name, int depth = 0) const
    {
        const auto t = owner_.ws_.sources()->typeInfo(types, plain(type, types).toStdString());
        if (!t || depth > 8) return std::nullopt;
        for (const DebugType::Field& f : t->fields)
            if (f.name == name) return f;
        for (const DebugType::Field& f : t->fields)
            if (f.name.empty() || f.name.starts_with("super_") || f.name.starts_with("field_"))
                if (auto inner = field(QString::fromStdString(f.type), types, name, depth + 1)) {
                    inner->offset += f.offset;
                    return inner;
                }
        return std::nullopt;
    }
    std::optional<Term> member(std::optional<Term> t, const QString& name)
    {
        t = withoutReference(t);
        if (t && plain(t->type, t->types).endsWith(QLatin1Char('*'))) t = target(*t);
        if (!t) return std::nullopt;
        if (t->type.isEmpty()) return fail(tr("type inconnu : précisez-le, par exemple ((Type*)rdi)->champ"));
        const auto info = owner_.ws_.sources()->typeInfo(t->types, plain(t->type, t->types).toStdString());
        if (!info || (info->kind != DebugType::Kind::Struct && info->kind != DebugType::Kind::Union)) return fail(tr("%1 n'est pas une structure").arg(t->type));
        const auto f = field(t->type, t->types, name.toStdString());
        if (!f) return fail(tr("%1 n'a pas de champ %2").arg(t->type, name));
        if (!t->bytes.empty()) {
            const size_t n = f->bits.width ? (f->bits.first + f->bits.width + 7) / 8 : f->size;
            if (!n || f->offset >= t->bytes.size() || n > t->bytes.size() - f->offset) return fail(tr("(indisponible ici)"));
            if (!t->known.empty()) {
                const auto known = t->known.subspan(f->offset, n);
                if (std::find(known.begin(), known.end(), 0) != known.end()) return fail(tr("(indisponible ici)"));
            }
            const auto part = t->bytes.subspan(f->offset, n);
            if (!f->bits.width) return Term{std::nullopt, 0, QString::fromStdString(f->type), f->size, t->types, false, part};
            const auto value = f->bits.read([&](uint8_t* dst, unsigned count) {
                std::memcpy(dst, part.data(), count);
                return true;
            });
            if (!value) return fail(tr("(indisponible ici)"));
            return Term{std::nullopt, *value, QString::fromStdString(f->type), f->size, t->types, true};
        }
        if (!t->place) return fail(tr("(indisponible ici)"));
        const uint64_t at = *t->place + f->offset;
        if (f->bits.width) {
            const auto value = f->bits.read([&](uint8_t* dst, unsigned n) { return proc_.read(at, dst, n) == n; });
            if (!value) return fail(tr("(indisponible ici)"));
            return Term{std::nullopt, *value, QString::fromStdString(f->type), f->size, t->types, true};
        }
        return Term{at, 0, QString::fromStdString(f->type), f->size, t->types};
    }
    std::optional<Term> element(std::optional<Term> t, const QString& index)
    {
        t = withoutReference(t);
        if (!t) return std::nullopt;
        const auto n = calculation(index);
        const auto first = n ? target(*t) : std::nullopt;
        if (!first) return std::nullopt;
        if (!first->size) return fail(tr("taille inconnue : %1").arg(first->type));
        Term e = *first;
        if (!first->bytes.empty()) {
            if (*n >= first->bytes.size() / first->size) return fail(tr("(indisponible ici)"));
            e.bytes = first->bytes.subspan(*n * first->size, first->size);
        } else e.place = *first->place + *n * first->size;
        return e;
    }

    // Nombre : accès à la C, variable, ou calcul ordinaire (registres, [mémoire], +, *).
    std::optional<uint64_t> calculation(const QString& text)
    {
        PathParser inner(owner_, text, registers_);
        inner.alone_ = true;
        const auto t = inner.parse();
        if (t) return inner.number(*t);
        if (!inner.error_.isEmpty()) return fail(inner.error_);
        std::string why;
        const auto v = evaluateAddress(&proc_, text.toStdString(), &why, &registers_);
        if (!v) return fail(QString::fromStdString(why));
        return v;
    }
    // Module où chercher le type d'une conversion : celui des variables locales, du code en cours, puis le programme.
    std::optional<uint64_t> moduleOfType(const QString& type)
    {
        owner_.local(QString());
        std::vector<uint64_t> places{owner_.localTypes_};
        if (const auto it = registers_.find("rip"); it != registers_.end()) places.push_back(it->second);
        if (const auto m = proc_.mainModule()) places.push_back(m->base);
        for (const uint64_t a : places)
            if (a && sizeOf(type, a)) return a;
        return std::nullopt;
    }

    std::optional<Term> unary()
    {
        if (take(QLatin1String("*"))) {
            ++operators_;
            const auto t = withoutReference(unary());
            return t ? target(*t) : std::nullopt;
        }
        if (take(QLatin1String("&"))) {
            ++operators_;
            const auto t = withoutReference(unary());
            if (!t) return std::nullopt;
            if (t->bitField) return fail(tr("un champ de bits n’a pas d’adresse propre"));
            if (!t->place) return fail(tr("cette valeur est dans un registre, sans adresse"));
            return Term{std::nullopt, *t->place, t->type.isEmpty() ? QString() : t->type + QLatin1Char('*'), word_, t->types};
        }
        // Conversion : (Player*)rdi. Elle porte sur tout ce qui suit, comme en C.
        static const QRegularExpression cast(QStringLiteral("\\G\\s*\\(([A-Za-z_][\\w\\s:<>,]*?)\\s*(\\*[\\s*]*)\\)\\s*(?=[\\w(\\[$#*&])"));
        if (const auto m = cast.match(text_, at_); m.hasMatch()) {
            at_ = m.capturedEnd();
            ++operators_;
            const auto t = unary();
            const auto v = t ? number(*t) : std::nullopt;
            if (!v) return std::nullopt;
            const QString stars = m.captured(2).remove(QRegularExpression(QStringLiteral("\\s")));
            const auto types = moduleOfType(m.captured(1));
            if (!types) return fail(tr("type inconnu : %1").arg(m.captured(1)));
            return Term{std::nullopt, *v, m.captured(1) + stars, word_, *types};
        }
        auto t = primary();
        while (t) {
            if (take(QLatin1String("->"))) arrow_ = true;
            else if (take(QLatin1String("["))) {
                ++operators_;
                const auto index = inside('[', ']');
                t = index ? element(t, *index) : std::nullopt;
                continue;
            } else if (!take(QLatin1String("."))) break;
            ++operators_;
            const auto name = identifier();
            t = name ? member(t, *name) : arrow_ ? std::optional<Term>(fail(tr("nom de champ attendu"))) : std::nullopt;
        }
        return t;
    }
    std::optional<Term> primary()
    {
        if (take(QLatin1String("("))) {
            const auto content = inside('(', ')');
            if (!content) return std::nullopt;
            PathParser inner(owner_, *content, registers_);
            inner.alone_ = true;
            if (auto t = inner.parse()) return t;
            if (!inner.error_.isEmpty()) return fail(inner.error_);
            const auto v = evaluateAddress(&proc_, content->toStdString(), nullptr, &registers_);
            return v ? std::optional<Term>(Term{std::nullopt, *v, {}, word_, 0}) : std::nullopt;
        }
        if (take(QLatin1String("["))) {
            const auto content = inside('[', ']');
            const auto a = content ? evaluateAddress(&proc_, content->toStdString(), nullptr, &registers_) : std::nullopt;
            return a ? std::optional<Term>(Term{a, 0, {}, word_, 0}) : std::nullopt;
        }
        if (const auto name = identifier()) {
            if (alone_) ++operators_; // un nom seul est déjà une valeur
            return variable(*name);
        }
        static const QRegularExpression digits(QStringLiteral("\\G#?\\w+"));
        const auto m = digits.match(text_, at_);
        if (!m.hasMatch()) return std::nullopt;
        at_ = m.capturedEnd();
        const auto v = evaluateAddress(&proc_, m.captured().toStdString(), nullptr, &registers_);
        return v ? std::optional<Term>(Term{std::nullopt, *v, {}, word_, 0}) : std::nullopt;
    }
    // Même ordre que pour un nom seul : registre, variable locale, variable globale.
    std::optional<Term> variable(const QString& name)
    {
        if (const auto it = registers_.find(name.toLower().toStdString()); it != registers_.end()) return Term{std::nullopt, it->second, {}, word_, 0};
        if (const VariableValue* v = owner_.local(name)) {
            if (!v->address && !v->raw && v->bytes.empty()) return fail(tr("(indisponible ici)"));
            return Term{v->address, v->raw.value_or(0), QString::fromStdString(v->var.type), v->var.size * std::max<uint32_t>(v->var.count, 1), owner_.localTypes_, false, v->bytes, v->known};
        }
        std::string why;
        const auto a = evaluateAddress(&proc_, name.toStdString(), &why, &registers_);
        if (!a) return text_.contains(QLatin1String("->")) ? std::optional<Term>(fail(QString::fromStdString(why))) : std::nullopt;
        if (const auto global = owner_.ws_.sources()->globalInfo(*a); global && static_cast<uint64_t>(global->place) == *a)
            return Term{a, 0, QString::fromStdString(global->type), global->size, *a};
        if (const auto symbol = owner_.ws_.symbols()->variableAt(*a); symbol && symbol->start == *a) return Term{a, 0, {}, word_, 0};
        return Term{std::nullopt, *a, {}, word_, 0};
    }

    WatchEvaluator& owner_;
    Process& proc_;
    QString text_;
    const SymbolMap& registers_;
    uint32_t word_;
    qsizetype at_ = 0;
    int operators_ = 0;
    bool arrow_ = false; // « -> » rencontré : c'est bien un accès à la C
    bool alone_ = false; // morceau d'une expression : un nom seul y est accepté
    QString error_;
};

QString WatchEvaluator::charText(uint64_t address)
{
    char buf[kMostText + 1] = {};
    const size_t got = ws_.process().read(address, buf, kMostText);
    if (!got) return {};
    QString t = QString::fromUtf8(buf, qsizetype(strnlen(buf, got)));
    if (std::any_of(t.cbegin(), t.cend(), [](QChar c) { return !c.isPrint() && c != QLatin1Char('\n') && c != QLatin1Char('\t'); })) return {};
    return QStringLiteral("\"%1\"").arg(t.replace(QLatin1Char('\n'), QLatin1String("\\n")).replace(QLatin1Char('\t'), QLatin1String("\\t")));
}

const VariableValue* WatchEvaluator::local(const QString& name)
{
    if (!locals_) {
        locals_.emplace();
        if (ws_.stopped())
            if (const auto r = ws_.debugger()->registers(ws_.debugger()->currentThread())) {
                const auto frames = callStack(ws_.process(), ws_.symbols(), *r);
                locals_ = readFrameVariables(ws_.process(), ws_.sources(), frames, *r, ws_.debugger()->xmm(ws_.debugger()->currentThread()), 1);
                if (!locals_->empty()) localTypes_ = frames[locals_->front().frame].address;
            }
    }
    for (const FrameVariableValues& frame : *locals_)
        for (const VariableValue& v : frame.variables)
            if (QString::fromStdString(v.var.name) == name) return &v;
    return nullptr;
}

// Valeur rangée en 'address', d'après son type écrit en C (debugtypes.hpp). Vide si le type n'est pas compris.
QString WatchEvaluator::typedText(uint64_t address, QString type, uint32_t size, int depth, const uint64_t* known, std::span<const uint8_t> bytes)
{
    static const QRegularExpression qualifiers(QStringLiteral("\\b(const|volatile|restrict|struct|class|union|enum)\\b\\s*"));
    static const QRegularExpression array(QStringLiteral("\\[(\\d+)\\]"));
    type = type.remove(qualifiers).trimmed();
    Process& proc = ws_.process();
    auto read = [&](uint64_t at, void* dst, size_t n) {
        if (bytes.empty()) return proc.read(at, dst, n) == n;
        if (at > bytes.size() || n > bytes.size() - at) return false;
        std::memcpy(dst, bytes.data() + at, n);
        return true;
    };
    if (const auto m = array.match(type); m.hasMatch() && type.endsWith(QLatin1Char(']'))) {
        const uint32_t count = m.captured(1).toUInt();
        if (!count || !size || size % count) return {};
        QString element = type;
        element.remove(m.capturedStart(), m.capturedLength());
        element = element.trimmed();
        if (bytes.empty() && element == QLatin1String("char"))
            if (const QString text = charText(address); !text.isEmpty()) return text;
        QStringList items;
        for (uint32_t i = 0; i < std::min<uint32_t>(count, kMostItems); ++i) {
            const QString item = typedText(address + uint64_t(i) * (size / count), element, size / count, depth + 1, nullptr, bytes);
            if (item.isEmpty()) return {};
            items << item;
        }
        if (count > kMostItems) items << QStringLiteral("…");
        return QStringLiteral("{%1}").arg(items.join(QStringLiteral(", ")));
    }
    uint64_t raw = 0;
    const bool small = size && size <= 8;
    if (known) raw = *known;
    else if (small && !read(address, &raw, size)) return QStringLiteral("?");
    if (type.endsWith(QLatin1Char('*')) || type.endsWith(QLatin1Char('&'))) {
        if (!small) return {};
        if (!raw) return QStringLiteral("NULL");
        const QString target = type.chopped(1).trimmed();
        QString what;
        if (target == QLatin1String("char")) what = charText(raw);
        else if (depth == 0)
            if (const auto t = ws_.sources()->typeInfo(types_, target.toStdString()); t && t->size) what = typedText(raw, target, static_cast<uint32_t>(t->size), depth + 1);
        return hexNumber(raw) + (what.isEmpty() ? QString() : QStringLiteral(" → ") + what);
    }
    if (const auto t = ws_.sources()->typeInfo(types_, type.toStdString())) {
        switch (t->kind) {
        case DebugType::Kind::Typedef: return depth < 12 && QString::fromStdString(t->target) != type ? typedText(address, QString::fromStdString(t->target), size, depth, known, bytes) : QString();
        case DebugType::Kind::Enum:
            if (!small) return {};
            for (const auto& [name, value] : t->values) {
                const uint64_t mask = size == 8 ? ~0ull : (1ull << (8 * size)) - 1;
                if ((static_cast<uint64_t>(value) & mask) == raw) return QStringLiteral("%1 (%2)").arg(QString::fromStdString(name)).arg(value);
            }
            return QString::number(raw);
        case DebugType::Kind::Struct:
        case DebugType::Kind::Union: {
            if (depth > 2) return QStringLiteral("{…}");
            QStringList parts;
            for (const DebugType::Field& f : t->fields) {
                if (parts.size() == kMostItems) {
                    parts << QStringLiteral("…");
                    break;
                }
                const auto part = f.bits.read([&](uint8_t* dst, unsigned n) { return read(address + f.offset, dst, n); });
                const QString value = f.bits.width && !part ? QStringLiteral("?") :
                    typedText(address + f.offset, QString::fromStdString(f.type), f.size, depth + 1, part ? &*part : nullptr, bytes);
                parts << QStringLiteral("%1 = %2").arg(QString::fromStdString(f.name), value.isEmpty() ? QStringLiteral("{…}") : value);
            }
            return QStringLiteral("{%1}").arg(parts.join(QStringLiteral(", ")));
        }
        }
    }
    if (!small) return {};
    if (type == QLatin1String("bool") || type == QLatin1String("_Bool")) return raw ? QStringLiteral("true") : QStringLiteral("false");
    if (type == QLatin1String("float") && size == 4) return QString::fromStdString(formatValue(ValueType::Float, reinterpret_cast<const uint8_t*>(&raw), 4));
    if (type == QLatin1String("double") && size == 8) return QString::fromStdString(formatValue(ValueType::Double, reinterpret_cast<const uint8_t*>(&raw), 8));
    if (type.contains(QLatin1Char('(')) || type.contains(QLatin1String("float")) || type.contains(QLatin1String("double"))) return {};
    static const QRegularExpression unsignedName(QStringLiteral("unsigned|^u?char(8|16|32)_t$|^uint|size_t$|^u(8|16|32|64|size)$"));
    if (type.contains(unsignedName)) return QString::number(raw);
    const int shift = 64 - 8 * int(size);
    return QString::number(static_cast<int64_t>(raw << shift) >> shift);
}

QString WatchEvaluator::valueAt(uint64_t moduleAddress, uint64_t address, const QString& type, uint32_t size, const uint64_t* known)
{
    if (!size || type.isEmpty() || (known && (size > 8 || type.contains('[')))) return {};
    types_ = moduleAddress;
    return typedText(address, type, size, 0, known);
}

WatchValue WatchEvaluator::evaluate(const QString& text, int type)
{
    const QString expression = text.trimmed();
    auto failed = [](const QString& why) { return WatchValue{false, why, {}, {}}; };
    if (!ws_.isOpen()) return failed(tr("Aucun programme ouvert."));
    Process& proc = ws_.process();

    // Registres d'abord : dans un débogueur, « si » ou « cx » sont eux, pas une variable du programme.
    SymbolMap registers;
    if (ws_.stopped())
        if (const auto r = ws_.debugger()->registers(ws_.debugger()->currentThread())) registers = registerSymbols(*r);

    std::optional<uint64_t> place; // la valeur est en mémoire
    QString declared;
    if (isName(expression) && !registers.contains(expression.toLower().toStdString())) {
        if (const VariableValue* v = local(expression)) {
            declared = QString::fromStdString(v->var.type);
            place = v->address;
            types_ = localTypes_;
            if (type < 0 || !place) {
                switch (v->state) {
                case VariableValue::State::Value: return {true, v->value, declared, place};
                case VariableValue::State::Unavailable: return {false, tr("(indisponible ici)"), declared, {}};
                default:
                    if (const QString value = typedText(*place, declared, v->var.size * std::max<uint32_t>(v->var.count, 1), 0); !value.isEmpty()) return {true, value, declared, place};
                    return {true, tr("en %1").arg(hexNumber(*place)), declared, place};
                }
            }
        }
    }
    std::string error;
    uint64_t value = 0;
    bool found = false;
    if (!place) {
        PathParser parser(*this, expression, registers);
        const auto term = parser.parse();
        // « programme.exe+10 » ressemble à un accès : l'écriture ordinaire garde la main quand elle a un sens.
        if (!term && !parser.error().isEmpty() &&
            (expression.contains(QLatin1String("->")) || !evaluateAddress(&proc, expression.toStdString(), nullptr, &registers)))
            return failed(parser.error());
        if (term) {
            found = true;
            place = term->place;
            value = term->value;
            if (!term->bytes.empty()) {
                // Une lecture avec type imposé doit utiliser le membre reconstitué, jamais une adresse fictive.
                if (!term->known.empty()) return failed(tr("(indisponible ici)"));
                if (type >= 0) {
                    const size_t n = fixedSize(static_cast<ValueType>(type));
                    if (!n || n > term->bytes.size()) return failed(tr("(indisponible ici)"));
                }
                std::memcpy(&value, term->bytes.data(), std::min(sizeof value, term->bytes.size()));
            }
            declared = term->type;
            types_ = term->types;
            if (type < 0 && !declared.isEmpty()) {
                if (const QString t = typedText(place.value_or(0), declared, term->size, 0, place || !term->bytes.empty() ? nullptr : &value, term->bytes); !t.isEmpty())
                    return {true, t, declared, place || term->bitField || !term->bytes.empty() ? place : std::optional<uint64_t>(value)};
                if (place) return {true, tr("en %1").arg(hexNumber(*place)), declared, place};
            }
        }
    }
    if (!place && !found) {
        if (const auto inner = addressPart(expression)) {
            place = evaluateAddress(&proc, inner->toStdString(), &error, &registers);
            if (!place) return failed(QString::fromStdString(error));
        } else {
            const auto v = evaluateAddress(&proc, expression.toStdString(), &error, &registers);
            if (!v) return failed(QString::fromStdString(error));
            value = *v;
            // Nom d'une variable globale : son contenu plutôt que son adresse.
            if (isName(expression) && !registers.contains(expression.toLower().toStdString())) {
                const auto global = ws_.sources()->globalInfo(value);
                if (global && static_cast<uint64_t>(global->place) == value) {
                    place = value;
                    types_ = value;
                    declared = QString::fromStdString(global->type);
                    if (type < 0)
                        if (const QString t = typedText(value, declared, global->size, 0); !t.isEmpty()) return {true, t, declared, place};
                } else if (const auto symbol = ws_.symbols()->variableAt(value); symbol && symbol->start == value) {
                    place = value;
                }
            }
        }
    }

    if (type >= 0) {
        const auto t = static_cast<ValueType>(type);
        uint8_t bytes[256] = {};
        size_t size = fixedSize(t);
        if (!size) { // texte ou octets : à l'adresse, que l'expression la donne ou la contienne entre crochets
            if (!place) place = value;
            size = proc.read(*place, bytes, t == ValueType::ByteArray ? 16 : kMostText * (t == ValueType::String16 ? 2 : 1));
            if (!size) return failed(tr("Mémoire illisible en %1").arg(hexNumber(*place)));
            if (t == ValueType::String) size = strnlen(reinterpret_cast<const char*>(bytes), size);
            if (t == ValueType::String16) {
                size_t n = 0;
                while (n + 1 < size && (bytes[n] || bytes[n + 1])) n += 2;
                size = n;
            }
            const QString shown = QString::fromStdString(formatValue(t, bytes, size));
            return {true, t == ValueType::ByteArray ? shown : QStringLiteral("\"%1\"").arg(shown), declared, place};
        }
        if (!place) std::memcpy(bytes, &value, sizeof value);
        else if (!proc.readExact(*place, bytes, size)) return failed(tr("Mémoire illisible en %1").arg(hexNumber(*place)));
        return {true, QString::fromStdString(formatValue(t, bytes, size)), declared, place};
    }

    if (place) {
        const auto v = proc.readPointer(*place);
        if (!v) return failed(tr("Mémoire illisible en %1").arg(hexNumber(*place)));
        value = *v;
    }
    const bool is64 = proc.is64Bit();
    QString shown = hexNumber(value);
    const int64_t number = is64 ? static_cast<int64_t>(value) : static_cast<int32_t>(value);
    if (value > 9 && number > -0x80000000LL && number <= 0xFFFFFFFFLL) shown += QStringLiteral(" (%1)").arg(number);
    if (const QString chain = describeChain(proc, ws_.symbols(), [this](uint64_t a) { return ws_.analysis(a); }, value, is64); !chain.isEmpty())
        shown += (chain.startsWith(QStringLiteral("→")) ? QStringLiteral(" ") : QStringLiteral(" → ")) + chain;
    return {true, shown, declared, place ? place : std::optional<uint64_t>(value)};
}
