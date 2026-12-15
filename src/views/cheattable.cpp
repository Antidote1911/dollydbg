#include "cheattable.h"

#include "expression.hpp"
#include "process.hpp"
#include "style.h"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QFont>
#include <QXmlStreamReader>

#include <algorithm>

#include <cstring>

using namespace cm;

QString freezeModeLabel(FreezeMode m)
{
    switch (m) {
    case FreezeMode::Normal: return QObject::tr("Gel normal");
    case FreezeMode::AllowIncrease: return QObject::tr("Autoriser les hausses");
    case FreezeMode::AllowDecrease: return QObject::tr("Autoriser les baisses");
    }
    return {};
}

double numericValue(ValueType t, Sign sign, const uint8_t* d)
{
    switch (t) {
    case ValueType::Byte:
    case ValueType::Int16:
    case ValueType::Int32:
    case ValueType::Int64: {
        const size_t n = fixedSize(t);
        uint64_t u = 0;
        std::memcpy(&u, d, n);
        if (!isSignedType(t, sign)) return static_cast<double>(u);
        if (n < 8 && (u >> (n * 8 - 1)) & 1) u |= ~uint64_t(0) << (n * 8);
        return static_cast<double>(static_cast<int64_t>(u));
    }
    case ValueType::Float: { float v; std::memcpy(&v, d, 4); return v; }
    case ValueType::Double: { double v; std::memcpy(&v, d, 8); return v; }
    default: return 0;
    }
}

namespace {

bool isPlainHex(const QString& s)
{
    static const QRegularExpression re(QStringLiteral("^(0x)?[0-9A-Fa-f]+$"));
    return re.match(s.trimmed()).hasMatch();
}

} // namespace

CheatTableModel::CheatTableModel(Process& proc, QObject* parent) : QAbstractTableModel(parent), proc_(proc) {}

int CheatTableModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : static_cast<int>(entries_.size());
}

int CheatTableModel::columnCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : ColCount; }

QVariant CheatTableModel::headerData(int section, Qt::Orientation o, int role) const
{
    if (o != Qt::Horizontal || role != Qt::DisplayRole) return {};
    switch (section) {
    case ColActive: return tr("Actif");
    case ColDescription: return tr("Description");
    case ColAddress: return tr("Adresse");
    case ColType: return tr("Type");
    case ColValue: return tr("Valeur");
    }
    return {};
}

Qt::ItemFlags CheatTableModel::flags(const QModelIndex& index) const
{
    if (!index.isValid()) return Qt::NoItemFlags;
    auto f = Qt::ItemIsEnabled | Qt::ItemIsSelectable;
    const auto& e = entries_[static_cast<size_t>(index.row())];
    if (index.column() == ColActive) f |= Qt::ItemIsUserCheckable;
    if (index.column() == ColDescription) f |= Qt::ItemIsEditable;
    if (index.column() == ColAddress && e.kind == CheatEntry::Value) f |= Qt::ItemIsEditable;
    if (index.column() == ColValue && e.kind == CheatEntry::Value) f |= Qt::ItemIsEditable;
    return f;
}

QVariant CheatTableModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid()) return {};
    const auto& e = entries_[static_cast<size_t>(index.row())];
    const bool script = e.kind == CheatEntry::Script;
    const bool group = e.kind == CheatEntry::Group;
    if (role == Qt::CheckStateRole && index.column() == ColActive) return checkState(index.row());
    if (role == Qt::DisplayRole || role == Qt::EditRole) {
        switch (index.column()) {
        case ColDescription: {
            if (role == Qt::EditRole) return e.description;
            // Retrait selon le niveau, flèche devant les lignes qui ont un contenu.
            QString s(e.depth * 4, QLatin1Char(' '));
            if (group || hasChildren(index.row())) s += e.collapsed ? QStringLiteral("▸ ") : QStringLiteral("▾ ");
            return s + e.description;
        }
        case ColAddress:
            if (script || group) return QString();
            if (role == Qt::EditRole || isPlainHex(e.address)) return e.address;
            if (e.resolved)
                return (e.address.contains('[') ? QStringLiteral("P→") : QString()) +
                       QString::fromStdString(hexAddress(*e.resolved)) +
                       (e.address.contains('[') ? QString() : QStringLiteral("  (%1)").arg(e.address));
            return e.address;
        case ColType: return typeLabel(index.row());
        case ColValue:
            if (group) return QString();
            if (script) return e.active ? tr("<script actif>") : tr("<script>");
            return e.display;
        }
    }
    if (role == Qt::ToolTipRole) {
        if (!e.error.isEmpty()) return e.error;
        if (index.column() == ColAddress && !script && !group) return e.address;
        if (index.column() == ColActive) {
            if (group) return tr("Activer / désactiver tout le groupe");
            return script ? tr("Activer / désactiver le script") : tr("Geler la valeur (%1)").arg(freezeModeLabel(e.freeze));
        }
    }
    if (role == Qt::ForegroundRole) {
        if (!e.error.isEmpty() && index.column() == ColValue) return e.resolved || e.display != tr("(script inactif)") ? Colors::Changed : Colors::Dim;
        if (index.column() == ColAddress && e.address.contains('[')) return Colors::Static;
        if (script && index.column() == ColDescription) return Colors::Accent;
    }
    if (role == Qt::FontRole && (index.column() == ColAddress || index.column() == ColValue)) return monospaceFont();
    if (role == Qt::FontRole && group && index.column() == ColDescription) {
        QFont f;
        f.setBold(true);
        return f;
    }
    return {};
}

QString CheatTableModel::typeLabel(int row) const
{
    const auto& e = entries_[static_cast<size_t>(row)];
    if (e.kind == CheatEntry::Group) return tr("Groupe");
    if (e.kind == CheatEntry::Script) return tr("Script");
    QString s = QString::fromUtf8(valueTypeLabel(e.type));
    if (!cm::fixedSize(e.type)) return QStringLiteral("%1[%2]").arg(s).arg(e.length);
    // Le signe n'est précisé que s'il diffère de la lecture habituelle du type.
    if (isInteger(e.type) && isSignedType(e.type, e.sign) != isSignedType(e.type, Sign::Default))
        s += QStringLiteral(", ") + (isSignedType(e.type, e.sign) ? tr("signé") : tr("non signé"));
    return s;
}

// ------------------------------------------------------------------ arborescence

int CheatTableModel::blockEnd(int row) const
{
    const int n = rowCount();
    int i = row + 1;
    while (i < n && entries_[static_cast<size_t>(i)].depth > entries_[static_cast<size_t>(row)].depth) ++i;
    return i;
}

int CheatTableModel::parentOf(int row) const
{
    for (int i = row - 1; i >= 0; --i)
        if (entries_[static_cast<size_t>(i)].depth < entries_[static_cast<size_t>(row)].depth) return i;
    return -1;
}

QList<int> CheatTableModel::topRows(QList<int> rows) const
{
    std::sort(rows.begin(), rows.end());
    QList<int> out;
    int covered = 0; // fin du dernier bloc retenu
    for (int r : rows) {
        if (r < covered || r < 0 || r >= rowCount()) continue;
        out << r;
        covered = blockEnd(r);
    }
    return out;
}

std::vector<bool> CheatTableModel::hiddenRows() const
{
    std::vector<bool> hidden(entries_.size(), false);
    int hideBelow = -1; // niveau de l'ancêtre replié le plus haut, -1 = aucun
    for (size_t i = 0; i < entries_.size(); ++i) {
        const auto& e = entries_[i];
        if (hideBelow >= 0 && e.depth > hideBelow) {
            hidden[i] = true;
            continue;
        }
        hideBelow = e.collapsed ? e.depth : -1;
    }
    return hidden;
}

Qt::CheckState CheatTableModel::checkState(int row) const
{
    const auto& e = entries_[static_cast<size_t>(row)];
    if (e.kind != CheatEntry::Group) return e.active ? Qt::Checked : Qt::Unchecked;
    int total = 0, on = 0;
    for (int i = row + 1, end = blockEnd(row); i < end; ++i) {
        const auto& c = entries_[static_cast<size_t>(i)];
        if (c.kind == CheatEntry::Group) continue;
        ++total;
        if (c.active) ++on;
    }
    return on == 0 ? Qt::Unchecked : on == total ? Qt::Checked : Qt::PartiallyChecked;
}

void CheatTableModel::setCollapsed(int row, bool on)
{
    auto& e = entries_[static_cast<size_t>(row)];
    if (e.collapsed == on) return;
    e.collapsed = on;
    entryChanged(row);
    emit modified();
    emit structureChanged();
}

void CheatTableModel::reinsertBlocks(const QList<int>& tops, int insertAt, int baseDepth, const CheatEntry* header)
{
    std::vector<bool> moving(entries_.size(), false);
    std::vector<CheatEntry> moved, rest;
    for (int t : tops) {
        const int root = entries_[static_cast<size_t>(t)].depth;
        for (int i = t, end = blockEnd(t); i < end; ++i) {
            moving[static_cast<size_t>(i)] = true;
            moved.push_back(entries_[static_cast<size_t>(i)]);
            moved.back().depth = baseDepth + (moved.back().depth - root);
        }
    }
    for (size_t i = 0; i < entries_.size(); ++i)
        if (!moving[i]) rest.push_back(std::move(entries_[i]));
    beginResetModel();
    auto at = rest.begin() + std::clamp<ptrdiff_t>(insertAt, 0, static_cast<ptrdiff_t>(rest.size()));
    if (header) at = rest.insert(at, *header) + 1;
    rest.insert(at, std::make_move_iterator(moved.begin()), std::make_move_iterator(moved.end()));
    entries_ = std::move(rest);
    endResetModel();
    emit modified();
    emit structureChanged();
}

int CheatTableModel::groupRows(const QList<int>& rows, const QString& name)
{
    const QList<int> tops = topRows(rows);
    CheatEntry g;
    g.kind = CheatEntry::Group;
    g.description = name;
    if (tops.isEmpty()) {
        addEntry(g);
        return rowCount() - 1;
    }
    // Le groupe prend la place et le niveau de la première ligne ; aucune ligne déplacée ne la précède.
    g.depth = entries_[static_cast<size_t>(tops.first())].depth;
    reinsertBlocks(tops, tops.first(), g.depth + 1, &g);
    return tops.first();
}

void CheatTableModel::ungroup(int row)
{
    if (row < 0 || row >= rowCount()) return;
    for (int i = row + 1, end = blockEnd(row); i < end; ++i) --entries_[static_cast<size_t>(i)].depth;
    beginRemoveRows({}, row, row);
    entries_.erase(entries_.begin() + row);
    endRemoveRows();
    if (rowCount()) emit dataChanged(index(0, 0), index(rowCount() - 1, ColCount - 1));
    emit modified();
    emit structureChanged();
}

bool CheatTableModel::moveToGroup(const QList<int>& rows, int groupRow)
{
    const QList<int> tops = topRows(rows);
    if (tops.isEmpty()) return true;
    int removedBefore = 0, insertAt = rowCount(), baseDepth = 0;
    if (groupRow >= 0) {
        for (int t : tops)
            if (groupRow >= t && groupRow < blockEnd(t)) return false; // un groupe ne va pas dans lui-même
        insertAt = blockEnd(groupRow);
        baseDepth = entries_[static_cast<size_t>(groupRow)].depth + 1;
        entries_[static_cast<size_t>(groupRow)].collapsed = false;
    }
    for (int t : tops) removedBefore += std::max(0, std::min(blockEnd(t), insertAt) - t);
    reinsertBlocks(tops, insertAt - removedBefore, baseDepth, nullptr);
    return true;
}

bool CheatTableModel::setData(const QModelIndex& index, const QVariant& value, int role)
{
    if (!index.isValid()) return false;
    int row = index.row();
    auto& e = entries_[static_cast<size_t>(row)];
    QString err;
    if (role == Qt::CheckStateRole && index.column() == ColActive) {
        bool on = value.toInt() == Qt::Checked;
        if (!setActive(row, on, &err)) {
            emit errorOccurred(err);
            return false;
        }
        return true;
    }
    if (role != Qt::EditRole) return false;
    switch (index.column()) {
    case ColDescription: e.description = value.toString(); break;
    case ColAddress:
        e.address = value.toString().trimmed();
        e.frozen.clear();
        break;
    case ColValue:
        if (!setValue(row, value.toString(), &err)) {
            emit errorOccurred(err);
            return false;
        }
        break;
    default: return false;
    }
    entryChanged(row);
    emit modified();
    return true;
}

void CheatTableModel::entryChanged(int row) { emit dataChanged(index(row, 0), index(row, ColCount - 1)); }

void CheatTableModel::addEntry(const CheatEntry& e)
{
    int row = static_cast<int>(entries_.size());
    beginInsertRows({}, row, row);
    entries_.push_back(e);
    endInsertRows();
    emit modified();
    emit structureChanged();
}

void CheatTableModel::removeEntries(QList<int> rows)
{
    // Blocs entiers (ligne + contenu), du dernier au premier pour garder les indices valides.
    const QList<int> tops = topRows(std::move(rows));
    for (auto it = tops.rbegin(); it != tops.rend(); ++it) {
        const int first = *it, end = blockEnd(first);
        for (int r = first; r < end; ++r) {
            auto& e = entries_[static_cast<size_t>(r)];
            if (e.kind == CheatEntry::Script && e.active) {
                std::string err;
                PatchScript::run(proc_, e.script.toStdString(), false, *e.state, &err);
            }
        }
        beginRemoveRows({}, first, end - 1);
        entries_.erase(entries_.begin() + first, entries_.begin() + end);
        endRemoveRows();
    }
    emit modified();
    emit structureChanged();
}

void CheatTableModel::moveEntry(int row, int delta)
{
    if (row < 0 || row >= rowCount() || delta == 0) return;
    const int depth = entries_[static_cast<size_t>(row)].depth;
    const int end = blockEnd(row);
    const auto b = entries_.begin();
    if (delta < 0) {
        // Voisine précédente de même niveau ; rien à faire si la ligne est la première de son groupe.
        int prev = row - 1;
        while (prev >= 0 && entries_[static_cast<size_t>(prev)].depth > depth) --prev;
        if (prev < 0 || entries_[static_cast<size_t>(prev)].depth != depth) return;
        beginMoveRows({}, row, end - 1, {}, prev);
        std::rotate(b + prev, b + row, b + end);
    } else {
        if (end >= rowCount() || entries_[static_cast<size_t>(end)].depth != depth) return;
        const int nextEnd = blockEnd(end);
        beginMoveRows({}, row, end - 1, {}, nextEnd);
        std::rotate(b + row, b + end, b + nextEnd);
    }
    endMoveRows();
    emit modified();
    emit structureChanged();
}

void CheatTableModel::clear()
{
    beginResetModel();
    entries_.clear();
    endResetModel();
    comments_.clear();
    bookmarks_.clear();
    emit notesChanged();
    emit structureChanged();
}

void CheatTableModel::setComment(const QString& address, const QString& text)
{
    auto it = std::find_if(comments_.begin(), comments_.end(), [&](const Note& n) { return n.address == address; });
    if (text.trimmed().isEmpty()) {
        if (it == comments_.end()) return;
        comments_.erase(it);
    } else if (it != comments_.end()) {
        it->text = text.trimmed();
    } else {
        comments_.append({address, text.trimmed()});
    }
    emit notesChanged();
    emit modified();
}

void CheatTableModel::addBookmark(const QString& address, const QString& name)
{
    removeBookmark(address);
    bookmarks_.append({address, name.trimmed().isEmpty() ? address : name.trimmed()});
    emit notesChanged();
    emit modified();
}

void CheatTableModel::removeBookmark(const QString& address)
{
    auto it = std::find_if(bookmarks_.begin(), bookmarks_.end(), [&](const Note& n) { return n.address == address; });
    if (it == bookmarks_.end()) return;
    bookmarks_.erase(it);
    emit notesChanged();
    emit modified();
}

void CheatTableModel::processChanged()
{
    for (auto& e : entries_) {
        e.active = false;
        e.frozen.clear();
        e.state = std::make_shared<ScriptState>();
        e.resolved.reset();
        e.display.clear();
    }
    if (!entries_.empty()) emit dataChanged(index(0, 0), index(rowCount() - 1, ColCount - 1));
}

const CheatEntry* CheatTableModel::symbolProvider(const QString& address) const
{
    static const QRegularExpression ident(QStringLiteral("[A-Za-z_][A-Za-z0-9_]*"));
    for (auto it = ident.globalMatch(address); it.hasNext();) {
        const QString name = it.next().captured(0);
        const QRegularExpression reg(QStringLiteral("registersymbol\\s*\\(\\s*%1\\s*\\)").arg(QRegularExpression::escape(name)),
                                     QRegularExpression::CaseInsensitiveOption);
        for (const auto& e : entries_)
            if (e.kind == CheatEntry::Script && e.script.contains(reg)) return &e;
    }
    return nullptr;
}

void CheatTableModel::refresh()
{
    if (entries_.empty()) return;
    for (auto& e : entries_) {
        if (e.kind != CheatEntry::Value) continue;
        if (!proc_.isOpen()) {
            e.display = QStringLiteral("??");
            e.resolved.reset();
            continue;
        }
        std::string err;
        e.resolved = evaluateAddress(&proc_, e.address.toStdString(), &err);
        if (!e.resolved) {
            // Symbole enregistré par un script inactif de la table : le dire plutôt que « ?? ».
            if (const CheatEntry* provider = symbolProvider(e.address); provider && !provider->active) {
                e.display = tr("(script inactif)");
                e.error = tr("Activez le script « %1 » : il enregistre le symbole utilisé par cette adresse.").arg(provider->description);
                continue;
            }
            e.display = QStringLiteral("??");
            e.error = QString::fromStdString(err);
            continue;
        }
        const size_t n = e.byteSize();
        std::vector<uint8_t> cur(n);
        bool ok = proc_.readExact(*e.resolved, cur.data(), n);
        if (e.active && e.frozen.size() == n) {
            bool write = true;
            if (ok && isNumeric(e.type) && e.freeze != FreezeMode::Normal) {
                double c = numericValue(e.type, e.sign, cur.data()), f = numericValue(e.type, e.sign, e.frozen.data());
                if ((e.freeze == FreezeMode::AllowIncrease && c > f) || (e.freeze == FreezeMode::AllowDecrease && c < f)) {
                    e.frozen = cur;
                    write = false;
                }
            }
            if (write && (!ok || cur != e.frozen)) {
                proc_.write(*e.resolved, e.frozen);
                cur = e.frozen;
                ok = true;
            }
        }
        e.error.clear();
        e.display = ok ? QString::fromStdString(formatValue(e.type, cur.data(), n, e.hex, e.sign)) : QStringLiteral("??");
    }
    emit dataChanged(index(0, ColAddress), index(rowCount() - 1, ColValue), {Qt::DisplayRole});
}

bool CheatTableModel::setValue(int row, const QString& text, QString* error)
{
    auto& e = entries_[static_cast<size_t>(row)];
    if (!proc_.isOpen()) {
        if (error) *error = tr("Aucun processus ouvert.");
        return false;
    }
    std::string err;
    auto addr = evaluateAddress(&proc_, e.address.toStdString(), &err);
    if (!addr) {
        if (error) *error = QString::fromStdString(err);
        return false;
    }
    auto bytes = encodeValue(e.type, text.toStdString(), e.hex);
    if (!bytes) {
        if (error) *error = tr("Valeur invalide pour le type %1 : « %2 »").arg(QString::fromUtf8(valueTypeLabel(e.type)), text);
        return false;
    }
    if (!isNumeric(e.type)) {
        // Textes : on complète / tronque à la longueur de l'entrée, sauf si elle est plus courte.
        if (static_cast<int>(bytes->size()) > e.length) e.length = static_cast<int>(bytes->size());
        else bytes->resize(static_cast<size_t>(e.length), 0);
    }
    if (!proc_.write(*addr, *bytes)) {
        if (error) *error = QString::fromStdString(proc_.lastError());
        return false;
    }
    if (e.active) e.frozen = *bytes;
    refresh();
    return true;
}

bool CheatTableModel::setActive(int row, bool on, QString* error)
{
    bool ok = true;
    if (entries_[static_cast<size_t>(row)].kind != CheatEntry::Group) {
        ok = setLeafActive(row, on, error);
    } else {
        // Groupe : tout le contenu ; la première erreur est rapportée, le reste est quand même tenté.
        for (int i = row + 1, end = blockEnd(row); i < end; ++i) {
            if (entries_[static_cast<size_t>(i)].kind == CheatEntry::Group) continue;
            QString err;
            if (!setLeafActive(i, on, &err) && ok) {
                ok = false;
                if (error) *error = err;
            }
        }
    }
    // Les cases des groupes dépendent de leur contenu.
    emit dataChanged(index(0, ColActive), index(rowCount() - 1, ColActive), {Qt::CheckStateRole});
    return ok;
}

bool CheatTableModel::setLeafActive(int row, bool on, QString* error)
{
    auto& e = entries_[static_cast<size_t>(row)];
    if (on == e.active) return true;
    if (!proc_.isOpen()) {
        if (error) *error = tr("Aucun processus ouvert.");
        return false;
    }
    if (e.kind == CheatEntry::Script) {
        std::string err;
        if (!PatchScript::run(proc_, e.script.toStdString(), on, *e.state, &err)) {
            if (error) *error = tr("Script « %1 » : %2").arg(e.description, QString::fromStdString(err));
            return false;
        }
        e.active = on;
    } else {
        if (on) {
            std::string err;
            auto addr = evaluateAddress(&proc_, e.address.toStdString(), &err);
            if (!addr) {
                if (error) *error = QString::fromStdString(err);
                return false;
            }
            e.frozen.resize(e.byteSize());
            if (!proc_.readExact(*addr, e.frozen.data(), e.frozen.size())) {
                if (error) *error = tr("Adresse illisible.");
                return false;
            }
        }
        e.active = on;
    }
    entryChanged(row);
    return true;
}

// ------------------------------------------------------------------ fichiers

bool CheatTableModel::save(const QString& path, QString* error) const
{
    QJsonArray arr;
    for (auto& e : entries_) {
        QJsonObject o;
        o["kind"] = e.kind == CheatEntry::Script ? "script" : e.kind == CheatEntry::Group ? "group" : "value";
        o["description"] = e.description;
        if (e.depth > 0) o["depth"] = e.depth;
        if (e.collapsed) o["collapsed"] = true;
        if (e.kind == CheatEntry::Script) {
            o["script"] = e.script;
        } else if (e.kind == CheatEntry::Value) {
            o["address"] = e.address;
            o["type"] = QString::fromUtf8(valueTypeId(e.type));
            if (!fixedSize(e.type)) o["length"] = e.length;
            if (e.hex) o["hex"] = true;
            if (e.sign != Sign::Default) o["sign"] = e.sign == Sign::Signed ? "signed" : "unsigned";
            if (e.freeze != FreezeMode::Normal) o["freeze"] = static_cast<int>(e.freeze);
            if (!e.display.isEmpty() && e.display != "??") o["lastValue"] = e.display;
        }
        arr.append(o);
    }
    QJsonObject root;
    root["format"] = "dollydbg-table";
    root["version"] = 2; // 2 : groupes (kind "group", depth, collapsed) et signe des entiers
    root["process"] = processName;
    root["entries"] = arr;
    auto notes = [](const QList<Note>& list, const char* key) {
        QJsonArray a;
        for (auto& n : list) a.append(QJsonObject{{"address", n.address}, {key, n.text}});
        return a;
    };
    if (!comments_.isEmpty()) root["comments"] = notes(comments_, "text");
    if (!bookmarks_.isEmpty()) root["bookmarks"] = notes(bookmarks_, "name");
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (error) *error = f.errorString();
        return false;
    }
    f.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    return true;
}

bool CheatTableModel::load(const QString& path, QString* error)
{
    if (path.endsWith(QStringLiteral(".ct"), Qt::CaseInsensitive)) return importCheatEngine(path, error);
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error) *error = f.errorString();
        return false;
    }
    QJsonParseError pe;
    auto doc = QJsonDocument::fromJson(f.readAll(), &pe);
    // « cheatmagic-table » : ancien nom du format, celui des tables déjà enregistrées.
    if (doc.isNull() || !QStringList{"dollydbg-table", "cheatmagic-table"}.contains(doc.object().value("format").toString())) {
        if (error) *error = tr("Fichier de table invalide : %1").arg(pe.errorString());
        return false;
    }
    auto root = doc.object();
    beginResetModel();
    entries_.clear();
    processName = root.value("process").toString();
    for (const auto& v : root.value("entries").toArray()) {
        auto o = v.toObject();
        CheatEntry e;
        e.description = o.value("description").toString();
        // Niveau borné : une ligne est au plus un cran sous la précédente.
        e.depth = std::clamp(o.value("depth").toInt(), 0, entries_.empty() ? 0 : entries_.back().depth + 1);
        e.collapsed = o.value("collapsed").toBool();
        if (o.value("kind").toString() == "group") {
            e.kind = CheatEntry::Group;
        } else if (o.value("kind").toString() == "script") {
            e.kind = CheatEntry::Script;
            e.script = o.value("script").toString();
        } else {
            e.address = o.value("address").toString();
            e.type = valueTypeFromId(o.value("type").toString().toStdString()).value_or(ValueType::Int32);
            e.length = o.value("length").toInt();
            e.hex = o.value("hex").toBool();
            const QString sign = o.value("sign").toString();
            e.sign = sign == "signed" ? Sign::Signed : sign == "unsigned" ? Sign::Unsigned : Sign::Default;
            e.freeze = static_cast<FreezeMode>(std::clamp(o.value("freeze").toInt(), 0, 2));
        }
        entries_.push_back(std::move(e));
    }
    endResetModel();
    comments_.clear();
    bookmarks_.clear();
    for (const auto& v : root.value("comments").toArray())
        comments_.append({v.toObject().value("address").toString(), v.toObject().value("text").toString()});
    for (const auto& v : root.value("bookmarks").toArray())
        bookmarks_.append({v.toObject().value("address").toString(), v.toObject().value("name").toString()});
    emit notesChanged();
    emit structureChanged();
    return true;
}

namespace {

QString unquote(QString s)
{
    s = s.trimmed();
    if (s.size() >= 2 && s.startsWith('"') && s.endsWith('"')) s = s.mid(1, s.size() - 2);
    return s;
}

struct CtEntry {
    QString desc, vtype, addr, script;
    QStringList offsets;
    int length = 0;
    bool unicode = false, hex = false, hasSign = false, showSigned = false;
};

void parseCtEntries(QXmlStreamReader& x, int depth, std::vector<CheatEntry>& out);

// Une entrée CE peut contenir d'autres entrées : elles deviennent ses enfants (niveau + 1). Une
// entrée sans type de valeur est un en-tête de groupe.
void parseCtEntry(QXmlStreamReader& x, int depth, std::vector<CheatEntry>& out)
{
    CtEntry c;
    std::vector<CheatEntry> children;
    while (x.readNextStartElement()) {
        const auto n = x.name();
        if (n == u"Description") c.desc = unquote(x.readElementText());
        else if (n == u"VariableType") c.vtype = x.readElementText().trimmed();
        else if (n == u"Address") c.addr = x.readElementText().trimmed();
        else if (n == u"Length" || n == u"ByteLength") c.length = x.readElementText().toInt();
        else if (n == u"Unicode") c.unicode = x.readElementText().trimmed() == "1";
        else if (n == u"ShowAsHex") c.hex = x.readElementText().trimmed() == "1";
        else if (n == u"ShowAsSigned") {
            c.hasSign = true;
            c.showSigned = x.readElementText().trimmed() == "1";
        }
        else if (n == u"AssemblerScript") c.script = x.readElementText();
        else if (n == u"Offsets") {
            while (x.readNextStartElement()) {
                if (x.name() == u"Offset") c.offsets << x.readElementText().trimmed();
                else x.skipCurrentElement();
            }
        } else if (n == u"CheatEntries") {
            parseCtEntries(x, depth + 1, children);
        } else {
            x.skipCurrentElement();
        }
    }
    {
        CheatEntry e;
        e.description = c.desc;
        e.depth = depth;
        if (c.vtype.isEmpty()) {
            e.kind = CheatEntry::Group;
        } else if (c.vtype == "Auto Assembler Script") {
            e.kind = CheatEntry::Script;
            e.script = c.script;
        } else {
            static const QMap<QString, ValueType> types = {
                {"Byte", ValueType::Byte},     {"2 Bytes", ValueType::Int16},  {"4 Bytes", ValueType::Int32},
                {"8 Bytes", ValueType::Int64}, {"Float", ValueType::Float},    {"Double", ValueType::Double},
                {"String", ValueType::String}, {"Array of byte", ValueType::ByteArray},
                {"Binary", ValueType::Byte}};
            e.type = types.value(c.vtype, ValueType::Int32);
            if (e.type == ValueType::String && c.unicode) e.type = ValueType::String16;
            e.length = c.length;
            if (e.type == ValueType::String16) e.length *= 2;
            if (!fixedSize(e.type) && e.length <= 0) e.length = 16;
            e.hex = c.hex;
            if (c.hasSign && isInteger(e.type)) e.sign = makeSign(e.type, c.showSigned);
            // CE liste les décalages du dernier appliqué au premier.
            QString expr = c.addr;
            if (!c.offsets.isEmpty()) {
                QStringList applied = c.offsets;
                std::reverse(applied.begin(), applied.end());
                expr = QStringLiteral("[%1]").arg(c.addr);
                for (int i = 0; i < applied.size(); ++i) {
                    if (i + 1 < applied.size())
                        expr = QStringLiteral("[%1+%2]").arg(expr, applied[i]);
                    else
                        expr += QStringLiteral("+") + applied[i];
                }
            }
            e.address = expr;
        }
        out.push_back(std::move(e));
    }
    for (auto& ch : children) out.push_back(std::move(ch));
}

void parseCtEntries(QXmlStreamReader& x, int depth, std::vector<CheatEntry>& out)
{
    while (x.readNextStartElement()) {
        if (x.name() == u"CheatEntry") parseCtEntry(x, depth, out);
        else x.skipCurrentElement();
    }
}

} // namespace

bool CheatTableModel::importCheatEngine(const QString& path, QString* error)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error) *error = f.errorString();
        return false;
    }
    QXmlStreamReader x(&f);
    std::vector<CheatEntry> out;
    if (x.readNextStartElement() && x.name() == u"CheatTable") {
        while (x.readNextStartElement()) {
            if (x.name() == u"CheatEntries") parseCtEntries(x, 0, out);
            else x.skipCurrentElement();
        }
    }
    if (x.hasError()) {
        if (error) *error = tr("Fichier Cheat Engine invalide : %1").arg(x.errorString());
        return false;
    }
    beginResetModel();
    entries_ = std::move(out);
    endResetModel();
    emit structureChanged();
    return true;
}
