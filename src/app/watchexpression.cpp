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
                locals_ = readFrameVariables(ws_.process(), ws_.sources(), frames, *r, 1);
                if (!locals_->empty()) localTypes_ = frames[locals_->front().frame].address;
            }
    }
    for (const FrameVariableValues& frame : *locals_)
        for (const VariableValue& v : frame.variables)
            if (QString::fromStdString(v.var.name) == name) return &v;
    return nullptr;
}

// Valeur rangée en 'address', d'après son type écrit en C (debugtypes.hpp). Vide si le type n'est pas compris.
QString WatchEvaluator::typedText(uint64_t address, QString type, uint32_t size, int depth)
{
    static const QRegularExpression qualifiers(QStringLiteral("\\b(const|volatile|restrict|struct|class|union|enum)\\b\\s*"));
    static const QRegularExpression array(QStringLiteral("\\[(\\d+)\\]"));
    type = type.remove(qualifiers).trimmed();
    Process& proc = ws_.process();
    if (const auto m = array.match(type); m.hasMatch() && type.endsWith(QLatin1Char(']'))) {
        const uint32_t count = m.captured(1).toUInt();
        if (!count || !size || size % count) return {};
        QString element = type;
        element.remove(m.capturedStart(), m.capturedLength());
        element = element.trimmed();
        if (element == QLatin1String("char"))
            if (const QString text = charText(address); !text.isEmpty()) return text;
        QStringList items;
        for (uint32_t i = 0; i < std::min<uint32_t>(count, kMostItems); ++i) {
            const QString item = typedText(address + uint64_t(i) * (size / count), element, size / count, depth + 1);
            if (item.isEmpty()) return {};
            items << item;
        }
        if (count > kMostItems) items << QStringLiteral("…");
        return QStringLiteral("{%1}").arg(items.join(QStringLiteral(", ")));
    }
    uint64_t raw = 0;
    const bool small = size && size <= 8;
    if (small && proc.read(address, &raw, size) != size) return QStringLiteral("?");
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
        case DebugType::Kind::Typedef: return depth < 12 && QString::fromStdString(t->target) != type ? typedText(address, QString::fromStdString(t->target), size, depth) : QString();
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
                const QString value = typedText(address + f.offset, QString::fromStdString(f.type), f.size, depth + 1);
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
    if (!place) {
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
