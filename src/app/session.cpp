// Session du programme : commentaires, marque-pages, étiquettes, points d'arrêt, patchs et disposition des
// graphes, enregistrés dans un fichier JSON par exécutable (dossier de données de DollyDbg, sous-dossier sessions).
#include "workspace.h"

#include "cheattable.h"
#include "disasm.hpp"
#include "debugger.hpp"
#include "expression.hpp"
#include "patchdialog.h"
#include "symbols.hpp"
#include "types.hpp"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QSaveFile>
#include <QSet>
#include <QSettings>
#include <QSignalBlocker>
#include <QCoreApplication>
#include <QStandardPaths>

#include <algorithm>

using namespace cm;

namespace {
constexpr int kSessionVersion = 1;

QString hexBytes(const QByteArray& b) { return QString::fromLatin1(b.toHex(' ').toUpper()); }
QByteArray fromHex(const QString& s) { return QByteArray::fromHex(s.toLatin1()); }
QByteArray toBytes(const std::vector<uint8_t>& v) { return QByteArray(reinterpret_cast<const char*>(v.data()), static_cast<qsizetype>(v.size())); }
std::vector<uint8_t> toVector(const QByteArray& b) { return std::vector<uint8_t>(b.begin(), b.end()); }
} // namespace

void Workspace::snapshotModules()
{
    if (!proc_->isOpen() || !proc_->isAlive()) return;
    auto mods = proc_->modules();
    if (mods.empty()) return;
    QSet<QString> before, after;
    for (const auto& m : modules_) before.insert(QString::fromStdString(m.name));
    for (const auto& m : mods) after.insert(QString::fromStdString(m.name));
    for (const QString& name : after - before) log(tr("Module chargé : %1.").arg(name));
    for (const QString& name : before - after) log(tr("Module déchargé : %1.").arg(name));
    modules_ = std::move(mods);
}

QString Workspace::addressExpression(uint64_t address) const
{
    // Liste vivante si possible, sinon la dernière connue (processus terminé).
    std::vector<ModuleInfo> live = proc_->isOpen() && proc_->isAlive() ? proc_->modules() : std::vector<ModuleInfo>{};
    const auto& mods = live.empty() ? modules_ : live;
    for (auto& m : mods)
        if (address >= m.base && address < m.end())
            return QStringLiteral("\"%1\"+%2").arg(QString::fromStdString(m.name), QString::number(address - m.base, 16).toUpper());
    return QString::number(address, 16).toUpper();
}

std::optional<uint64_t> Workspace::resolve(const QString& expression) const
{
    if (!proc_->isOpen()) return std::nullopt;
    return evaluateAddress(proc_.get(), expression.toStdString());
}

// ---------------------------------------------------------------- étiquettes

void Workspace::setLabel(uint64_t address, const QString& name)
{
    const QString key = addressExpression(address);
    if (name.trimmed().isEmpty()) labels_.remove(key);
    else labels_[key] = name.trimmed();
    applyLabels();
}

void Workspace::removeLabel(const QString& expression)
{
    if (labels_.remove(expression)) applyLabels();
}

QString Workspace::labelAt(uint64_t address) const
{
    return labels_.value(addressExpression(address));
}

void Workspace::applyLabels()
{
    std::map<uint64_t, std::string> resolved;
    for (auto it = labels_.cbegin(); it != labels_.cend(); ++it)
        if (auto a = resolve(it.key())) resolved[*a] = it.value().toStdString();
    symbols_->setUserLabels(std::move(resolved));
    emit labelsChanged();
}

// ---------------------------------------------------------------- expressions surveillées

void Workspace::setWatches(const QList<Watch>& watches)
{
    if (watches == watches_) return;
    watches_ = watches;
    emit watchesChanged();
}

void Workspace::addWatch(const QString& expression, int type)
{
    const Watch w{expression.trimmed(), type};
    if (w.expression.isEmpty() || watches_.contains(w)) return;
    setWatches(watches_ + QList<Watch>{w});
}

// ---------------------------------------------------------------- sources déplacées

void Workspace::applySourceFolders()
{
    std::vector<std::pair<std::string, std::string>> folders;
    for (const QString& f : QSettings().value(QStringLiteral("sources/folders")).toStringList())
        folders.emplace_back(f.section(QLatin1Char('\t'), 0, 0).toStdString(), f.section(QLatin1Char('\t'), 1).toStdString());
    sources_->setSourceFolders(std::move(folders));
}

bool Workspace::relocateSource(const QString& recorded, const QString& actual)
{
    // Fin commune des deux chemins, par noms entiers ; ce qui précède est ce qui a changé.
    auto slashes = [](QString s) { return s.replace(QLatin1Char('\\'), QLatin1Char('/')); };
    QStringList from = slashes(recorded).split(QLatin1Char('/')), to = slashes(actual).split(QLatin1Char('/'));
    int common = 0;
    qsizetype tail = 0; // longueur de cette fin, barres comprises
    while (!from.isEmpty() && !to.isEmpty() && from.last() == to.last() && !from.last().isEmpty()) {
        tail += from.last().size() + 1;
        from.removeLast();
        to.removeLast();
        ++common;
    }
    if (!common) return false;
    const QString line = recorded.left(std::max<qsizetype>(0, recorded.size() - tail)) + QLatin1Char('\t') + actual.left(std::max<qsizetype>(0, actual.size() - tail));
    QStringList folders = QSettings().value(QStringLiteral("sources/folders")).toStringList();
    folders.removeAll(line);
    folders.prepend(line); // le dernier choix passe en premier
    QSettings().setValue(QStringLiteral("sources/folders"), folders);
    applySourceFolders();
    emit sourcesMoved();
    return true;
}

// ---------------------------------------------------------------- disposition des graphes

QString Workspace::localName(uint64_t function, const QString& original) const
{
    return localNames_.value(addressExpression(function)).value(original);
}

void Workspace::setLocalName(uint64_t function, const QString& original, const QString& name)
{
    const QString key = addressExpression(function);
    auto& names = localNames_[key];
    if (name.isEmpty()) names.remove(original);
    else names[original] = name;
    if (names.isEmpty()) localNames_.remove(key);
    emit labelsChanged();
}

void Workspace::setProgramTypes(const QString& declarations)
{
    if (declarations == programTypes_) return;
    programTypes_ = declarations;
    emit labelsChanged();
}

QString Workspace::typeAt(uint64_t address) const { return addressTypes_.isEmpty() ? QString() : addressTypes_.value(addressExpression(address)); }

void Workspace::setTypeAt(uint64_t address, const QString& text)
{
    const QString key = addressExpression(address);
    if (text.trimmed().isEmpty()) addressTypes_.remove(key);
    else addressTypes_[key] = text.trimmed();
    emit labelsChanged();
}

QMap<QString, QString> Workspace::localTypes(uint64_t function) const { return localTypes_.value(addressExpression(function)); }

void Workspace::setLocalType(uint64_t function, const QString& place, const QString& type)
{
    const QString key = addressExpression(function);
    auto& types = localTypes_[key];
    if (type.trimmed().isEmpty()) types.remove(place);
    else types[place] = type.trimmed();
    if (types.isEmpty()) localTypes_.remove(key);
    emit labelsChanged();
}

QPointF Workspace::graphBlockOffset(uint64_t entry, uint64_t block) const
{
    if (block < entry) return {};
    return graphLayouts_.value(addressExpression(entry)).value(block - entry);
}

void Workspace::setGraphBlockOffset(uint64_t entry, uint64_t block, QPointF offset)
{
    if (block < entry) return;
    const QString key = addressExpression(entry);
    auto& blocks = graphLayouts_[key];
    if (offset.manhattanLength() < 1) blocks.remove(block - entry);
    else blocks[block - entry] = offset;
    if (blocks.isEmpty()) graphLayouts_.remove(key);
}

bool Workspace::hasGraphLayout(uint64_t entry) const { return graphLayouts_.contains(addressExpression(entry)); }

void Workspace::clearGraphLayout(uint64_t entry) { graphLayouts_.remove(addressExpression(entry)); }

// ---------------------------------------------------------------- patchs

bool Workspace::applySavedPatch(int index, QString* error)
{
    if (refreshProgramIdentity()) {
        if (error) *error = tr("Le programme a changé. Sélectionnez une modification de la session actuelle.");
        return false;
    }
    if (index < 0 || index >= savedPatches_.size()) return false;
    const SavedPatch p = savedPatches_[index];
    const auto a = resolve(p.address);
    if (!a) {
        if (error) *error = tr("Adresse introuvable : %1 (module non chargé ?)").arg(p.address);
        return false;
    }
    std::vector<uint8_t> cur(static_cast<size_t>(p.original.size()));
    if (!proc_->readExact(*a, cur.data(), cur.size())) {
        if (error) *error = tr("Lecture impossible en %1.").arg(QString::fromStdString(hexAddress(*a)));
        return false;
    }
    if (toBytes(cur) == p.patched) { // déjà présent (binaire patché sur le disque) : seulement noté comme appliqué
        patches_[*a] = toVector(p.original);
        savedPatches_.removeAt(index);
        emit patchesChanged();
        return true;
    }
    if (toBytes(cur) != p.original) {
        if (error) *error = tr("Le code en %1 ne correspond plus aux octets d'origine enregistrés (programme mis à jour ?).")
                                .arg(QString::fromStdString(proc_->describeAddress(*a)));
        return false;
    }
    if (!proc_->write(*a, toVector(p.patched))) {
        if (error) *error = tr("Écriture impossible : %1").arg(QString::fromStdString(proc_->lastError()));
        return false;
    }
    patches_[*a] = toVector(p.original);
    savedPatches_.removeAt(index);
    emit patchesChanged();
    return true;
}

int Workspace::adoptPresentPatches()
{
    if (!proc_->isOpen()) return 0;
    int adopted = 0;
    for (int i = savedPatches_.size() - 1; i >= 0; --i) {
        const SavedPatch& p = savedPatches_[i];
        const auto a = resolve(p.address);
        if (!a || p.patched == p.original || overlapsCodePatch(patches_, *a, static_cast<size_t>(p.patched.size()))) continue;
        std::vector<uint8_t> cur(static_cast<size_t>(p.patched.size()));
        if (!proc_->readExact(*a, cur.data(), cur.size()) || toBytes(cur) != p.patched) continue;
        patches_[*a] = toVector(p.original);
        savedPatches_.removeAt(i);
        ++adopted;
    }
    if (adopted) emit patchesChanged();
    return adopted;
}

namespace {
QString csvField(const QString& s)
{
    if (!s.contains(QLatin1Char(',')) && !s.contains(QLatin1Char('"')) && !s.contains(QLatin1Char('\n'))) return s;
    return QLatin1Char('"') + QString(s).replace(QLatin1String("\""), QLatin1String("\"\"")) + QLatin1Char('"');
}

bool writeExport(const QString& path, const QJsonObject& json, const QList<QStringList>& rows, QString* error)
{
    QByteArray data;
    if (path.endsWith(QLatin1String(".csv"), Qt::CaseInsensitive)) {
        for (const QStringList& r : rows) {
            QStringList fields;
            for (const QString& f : r) fields << csvField(f);
            data += fields.join(QLatin1Char(',')).toUtf8() + "\n";
        }
    } else {
        data = QJsonDocument(json).toJson();
    }
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly) || f.write(data) != data.size() || !f.commit()) {
        if (error) *error = f.errorString();
        return false;
    }
    return true;
}

QString absoluteText(const std::optional<uint64_t>& a) { return a ? QStringLiteral("0x") + QString::number(*a, 16).toUpper() : QString(); }
} // namespace

bool Workspace::exportPatches(const QString& path, QString* error) const
{
    QJsonArray list;
    QList<QStringList> rows{{QStringLiteral("address"), QStringLiteral("absolute"), QStringLiteral("state"), QStringLiteral("original"),
                             QStringLiteral("patched")}};
    auto add = [&](const QString& expr, std::optional<uint64_t> a, const QString& state, const QByteArray& orig, const QByteArray& patched) {
        list.append(QJsonObject{{"address", expr}, {"absolute", absoluteText(a)}, {"state", state},
                                {"original", hexBytes(orig)}, {"patched", hexBytes(patched)}});
        rows << QStringList{expr, absoluteText(a), state, hexBytes(orig), hexBytes(patched)};
    };
    for (auto& [a, orig] : patches_) {
        std::vector<uint8_t> cur(orig.size());
        const bool ok = proc_->isOpen() && proc_->readExact(a, cur.data(), cur.size());
        add(addressExpression(a), a, QStringLiteral("applied"), toBytes(orig), ok ? toBytes(cur) : QByteArray());
    }
    for (const SavedPatch& p : savedPatches_) add(p.address, resolve(p.address), QStringLiteral("disabled"), p.original, p.patched);
    const QJsonObject root{{"format", "dollydbg-patches"}, {"program", QString::fromStdString(proc_->name())}, {"patches", list}};
    return writeExport(path, root, rows, error);
}

bool Workspace::exportBreakpoints(const QString& path, QString* error)
{
    snapshotBreakpoints();
    static const char* kinds[] = {"write", "access", "execute"};
    static const char* actions[] = {"break", "log", "registers"};
    QJsonArray list;
    QList<QStringList> rows{{QStringLiteral("address"), QStringLiteral("absolute"), QStringLiteral("kind"), QStringLiteral("length"),
                             QStringLiteral("hardware"), QStringLiteral("enabled"), QStringLiteral("action"), QStringLiteral("condition"),
                             QStringLiteral("assignments"), QStringLiteral("log")}};
    for (const SavedBreakpoint& b : std::as_const(breakpoints_)) {
        const QString kind = QString::fromLatin1(b.kind >= 0 && b.kind < 3 ? kinds[b.kind] : "?");
        const QString action = QString::fromLatin1(b.action >= 0 && b.action < 3 ? actions[b.action] : "?");
        const QString absolute = absoluteText(resolve(b.address));
        list.append(QJsonObject{{"address", b.address}, {"absolute", absolute}, {"kind", kind}, {"length", b.length},
                                {"hardware", b.hardware}, {"enabled", b.enabled}, {"action", action}, {"condition", b.condition},
                                {"assignments", b.assignments}, {"log", b.logMessage}});
        rows << QStringList{b.address, absolute, kind, QString::number(b.length), b.hardware ? "yes" : "no", b.enabled ? "yes" : "no",
                            action, b.condition, b.assignments, b.logMessage};
    }
    const QJsonObject root{{"format", "dollydbg-breakpoints"}, {"program", QString::fromStdString(proc_->name())}, {"breakpoints", list}};
    return writeExport(path, root, rows, error);
}

namespace {
// Champs CSV d'une ligne de texte (guillemets doublés, virgules et retours à la ligne entre guillemets).
QList<QStringList> parseCsv(const QString& text)
{
    QList<QStringList> rows;
    QStringList row;
    QString field;
    bool quoted = false, any = false;
    for (qsizetype i = 0; i < text.size(); ++i) {
        const QChar c = text[i];
        if (quoted) {
            if (c == QLatin1Char('"') && i + 1 < text.size() && text[i + 1] == QLatin1Char('"')) field += c, ++i;
            else if (c == QLatin1Char('"')) quoted = false;
            else field += c;
        } else if (c == QLatin1Char('"')) quoted = any = true;
        else if (c == QLatin1Char(',')) row << field, field.clear(), any = true;
        else if (c == QLatin1Char('\n')) {
            if (any || !field.isEmpty()) rows << (row << field);
            row.clear(), field.clear(), any = false;
        } else if (c != QLatin1Char('\r')) field += c, any = true;
    }
    if (any || !field.isEmpty()) rows << (row << field);
    return rows;
}

// Entrées d'un fichier exporté : JSON (objet 'format' / liste 'key') ou CSV (première ligne : noms des colonnes).
std::optional<QList<QJsonObject>> readExport(const QString& path, const QString& format, const QString& key, QString* error)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error) *error = f.errorString();
        return std::nullopt;
    }
    const QByteArray data = f.readAll();
    QList<QJsonObject> entries;
    if (path.endsWith(QLatin1String(".csv"), Qt::CaseInsensitive)) {
        const QList<QStringList> rows = parseCsv(QString::fromUtf8(data));
        if (rows.isEmpty() || !rows.first().contains(QLatin1String("address"))) {
            if (error) *error = QCoreApplication::translate("Workspace", "Fichier CSV sans colonne « address ».");
            return std::nullopt;
        }
        for (qsizetype r = 1; r < rows.size(); ++r) {
            QJsonObject o;
            for (qsizetype c = 0; c < rows.first().size() && c < rows[r].size(); ++c) o[rows.first()[c]] = rows[r][c];
            entries << o;
        }
        return entries;
    }
    QJsonParseError parse;
    const QJsonObject root = QJsonDocument::fromJson(data, &parse).object();
    if (parse.error != QJsonParseError::NoError || root.value("format").toString() != format) {
        if (error) *error = QCoreApplication::translate("Workspace", "Ce fichier n'est pas un export de DollyDbg (%1).").arg(format);
        return std::nullopt;
    }
    for (const QJsonValue& v : root.value(key).toArray()) entries << v.toObject();
    return entries;
}

// Oui/non du CSV (« yes », « no ») ou booléen du JSON.
bool flag(const QJsonValue& v, bool fallback)
{
    if (v.isBool()) return v.toBool();
    const QString s = v.toString().trimmed().toLower();
    if (s == QLatin1String("yes") || s == QLatin1String("true") || s == QLatin1String("1")) return true;
    if (s == QLatin1String("no") || s == QLatin1String("false") || s == QLatin1String("0")) return false;
    return fallback;
}

// Nom ("write", "break"…) ou numéro ; -1 si inconnu.
int enumValue(const QJsonValue& v, std::initializer_list<const char*> names, int fallback)
{
    if (v.isDouble()) return v.toInt();
    const QString s = v.toString().trimmed().toLower();
    if (s.isEmpty()) return fallback;
    int i = 0;
    for (const char* n : names) {
        if (s == QLatin1String(n)) return i;
        ++i;
    }
    bool ok = false;
    const int n = s.toInt(&ok);
    return ok && n >= 0 && n < static_cast<int>(names.size()) ? n : -1;
}

// Adresse d'une entrée : l'expression "module"+décalage, sinon l'adresse absolue.
QString entryAddress(const QJsonObject& o)
{
    const QString expr = o.value("address").toString().trimmed();
    if (!expr.isEmpty()) return expr;
    QString abs = o.value("absolute").toString().trimmed();
    if (abs.startsWith(QLatin1String("0x"), Qt::CaseInsensitive)) abs = abs.mid(2);
    return abs.toUpper();
}
} // namespace

int Workspace::importPatches(const QString& path, QString* error)
{
    if (!proc_->isOpen()) {
        if (error) *error = tr("Ouvrez d'abord un processus.");
        return -1;
    }
    const auto entries = readExport(path, QStringLiteral("dollydbg-patches"), QStringLiteral("patches"), error);
    if (!entries) return -1;
    int added = 0;
    for (const QJsonObject& o : *entries) {
        SavedPatch p{entryAddress(o), fromHex(o.value("original").toString()), fromHex(o.value("patched").toString())};
        if (p.address.isEmpty() || p.original.isEmpty() || p.original.size() != p.patched.size() || p.original == p.patched) continue;
        if (std::any_of(savedPatches_.cbegin(), savedPatches_.cend(), [&](const SavedPatch& s) { return s.address == p.address; })) continue;
        const auto a = resolve(p.address);
        if (a && overlapsCodePatch(patches_, *a, static_cast<size_t>(p.original.size()))) continue; // déjà appliqué
        savedPatches_ << p;
        ++added;
    }
    if (added) {
        adoptPresentPatches();
        emit patchesChanged();
    }
    return added;
}

int Workspace::importBreakpoints(const QString& path, QString* error)
{
    if (!proc_->isOpen()) {
        if (error) *error = tr("Ouvrez d'abord un processus.");
        return -1;
    }
    const auto entries = readExport(path, QStringLiteral("dollydbg-breakpoints"), QStringLiteral("breakpoints"), error);
    if (!entries) return -1;
    snapshotBreakpoints();
    int added = 0;
    for (const QJsonObject& o : *entries) {
        SavedBreakpoint b;
        b.address = entryAddress(o);
        b.kind = enumValue(o.value("kind"), {"write", "access", "execute"}, static_cast<int>(WatchKind::Execute));
        b.action = enumValue(o.value("action"), {"break", "log", "registers"}, 0);
        if (b.address.isEmpty() || b.kind < 0 || b.action < 0) continue;
        b.length = std::max(1, o.value("length").isDouble() ? o.value("length").toInt() : o.value("length").toString().toInt());
        b.hardware = flag(o.value("hardware"), false);
        b.enabled = flag(o.value("enabled"), true);
        b.condition = o.value("condition").toString();
        b.assignments = o.value("assignments").toString();
        b.logMessage = o.contains("log") ? o.value("log").toString() : o.value("logMessage").toString();
        if (std::any_of(breakpoints_.cbegin(), breakpoints_.cend(),
                        [&](const SavedBreakpoint& s) { return s.address == b.address && s.kind == b.kind; }))
            continue;
        pendingBreakpoints_ << b;
        breakpoints_ << b;
        ++added;
    }
    if (added) {
        restoreBreakpoints(); // posés tout de suite si le débogueur est attaché, sinon à l'attachement
        snapshotBreakpoints();
        emit breakpointsChanged();
    }
    return added;
}

void Workspace::forgetSavedPatch(int index)
{
    if (index < 0 || index >= savedPatches_.size()) return;
    savedPatches_.removeAt(index);
    emit patchesChanged();
}

bool Workspace::restorePatch(uint64_t address, QString* error, bool keep)
{
    if (refreshProgramIdentity()) {
        if (error) *error = tr("Le programme a changé. Sélectionnez une modification de la session actuelle.");
        return false;
    }
    auto it = patches_.upper_bound(address);
    if (it == patches_.begin()) return false;
    --it;
    if (address - it->first >= it->second.size()) return false;
    const uint64_t start = it->first;
    const std::vector<uint8_t> original = it->second;
    std::vector<uint8_t> current(original.size());
    const bool read = proc_->readExact(start, current.data(), current.size());
    if (!restoreCodePatch(*proc_, patches_, start, error)) return false;
    if (keep && read && current != original) {
        const QString expr = addressExpression(start);
        savedPatches_.removeIf([&](const SavedPatch& p) { return p.address == expr; });
        savedPatches_ << SavedPatch{expr, toBytes(original), toBytes(current)};
    }
    emit patchesChanged();
    return true;
}

bool Workspace::patchToTable(const QString& savedAddress, uint64_t address, QString* error)
{
    auto fail = [error](const QString& why) {
        if (error) *error = why;
        return false;
    };
    std::vector<uint8_t> original, patched;
    uint64_t at = address;
    int saved = -1;
    for (int i = 0; i < savedPatches_.size() && !savedAddress.isEmpty(); ++i)
        if (savedPatches_[i].address == savedAddress) saved = i;
    if (!savedAddress.isEmpty() && saved < 0) return fail(tr("Patch introuvable."));
    if (saved < 0) {
        const auto it = patches_.find(address);
        if (it == patches_.end()) return fail(tr("Patch introuvable."));
        original = it->second;
        patched.resize(original.size());
        if (!proc_->readExact(address, patched.data(), patched.size())) return fail(tr("Mémoire illisible."));
    } else {
        const SavedPatch& p = savedPatches_.at(saved);
        const auto a = resolve(p.address);
        if (!a) return fail(tr("%1 : module absent.").arg(p.address));
        at = *a;
        original.assign(p.original.begin(), p.original.end());
        patched.assign(p.patched.begin(), p.patched.end());
    }
    const QString where = QString::fromStdString(proc_->describeAddress(at));
    const QString description = tr("Patch %1").arg(where);
    std::string err;
    const auto script = cm::replaceScript(*proc_, at, patched, description.toStdString(), &err, &original);
    if (!script) return fail(where + QStringLiteral(" : ") + QString::fromStdString(err));
    QString why;
    if (saved < 0 && !restorePatch(address, &why, false)) return fail(where + QStringLiteral(" : ") + why);
    addScript(description, QString::fromStdString(*script));
    if (saved < 0 && !table_->setActive(table_->rowCount() - 1, true, &why)) return fail(where + QStringLiteral(" : ") + why);
    if (saved >= 0) forgetSavedPatch(saved);
    return true;
}

void Workspace::snapshotPatches()
{
    if (!proc_->isOpen() || !proc_->isAlive()) return;
    std::map<uint64_t, std::vector<uint8_t>> now;
    for (auto& [a, orig] : patches_) {
        std::vector<uint8_t> cur(orig.size());
        if (proc_->readExact(a, cur.data(), cur.size())) now[a] = std::move(cur);
        else if (auto it = patchedBytes_.find(a); it != patchedBytes_.end()) now[a] = it->second;
    }
    patchedBytes_ = std::move(now);
}

void Workspace::notifyPatchesChanged()
{
    savedPatches_.removeIf([this](const SavedPatch& p) {
        const auto a = resolve(p.address);
        return a && overlapsCodePatch(patches_, *a, static_cast<size_t>(p.original.size()));
    });
    emit patchesChanged();
}

// ---------------------------------------------------------------- points d'arrêt

void Workspace::snapshotBreakpoints()
{
    if (!attached()) return;
    QList<SavedBreakpoint> list;
    for (const Breakpoint& b : debugger_->breakpoints()) {
        if (b.action == BreakpointAction::Log && b.logMessage.empty()) continue; // surveillance interne
        SavedBreakpoint s;
        s.address = addressExpression(b.address);
        s.kind = static_cast<int>(b.kind);
        s.length = b.length;
        s.action = static_cast<int>(b.action);
        s.hardware = b.hardware;
        s.enabled = b.enabled;
        s.condition = QString::fromStdString(b.condition);
        s.assignments = QString::fromStdString(b.assignments);
        s.logMessage = QString::fromStdString(b.logMessage);
        list << s;
    }
    // Ceux qui attendent encore leur module restent dans la session.
    breakpoints_ = list + pendingBreakpoints_;
}

void Workspace::restoreBreakpoints()
{
    if (!attached() || pendingBreakpoints_.isEmpty()) return;
    QList<SavedBreakpoint> still;
    int restored = 0;
    for (const SavedBreakpoint& s : std::as_const(pendingBreakpoints_)) {
        const auto a = resolve(s.address);
        if (!a || !proc_->moduleAt(*a)) {
            // Adresse absolue hors module, ou module pas encore chargé : réessayé au prochain arrêt.
            if (s.address.startsWith('"')) still << s;
            continue;
        }
        if (debugger_->breakpointAt(*a) && static_cast<WatchKind>(s.kind) == WatchKind::Execute) continue;
        std::string err;
        const int id = debugger_->addBreakpoint(*a, static_cast<WatchKind>(s.kind), s.length, s.hardware, &err);
        if (!id) {
            log(tr("Point d'arrêt de la session non restauré en %1 : %2").arg(s.address, QString::fromStdString(err)));
            continue;
        }
        if (!s.condition.isEmpty()) debugger_->setBreakpointCondition(id, s.condition.toStdString(), nullptr);
        if (static_cast<BreakpointAction>(s.action) == BreakpointAction::SetRegisters && !s.assignments.isEmpty())
            debugger_->setBreakpointAssignments(id, s.assignments.toStdString(), nullptr);
        if (static_cast<BreakpointAction>(s.action) == BreakpointAction::Log && !s.logMessage.isEmpty())
            debugger_->setBreakpointLogMessage(id, s.logMessage.toStdString());
        if (!s.enabled) debugger_->setBreakpointEnabled(id, false);
        ++restored;
    }
    pendingBreakpoints_ = still;
    if (restored) {
        log(tr("%n point(s) d'arrêt de la session restauré(s).", nullptr, restored));
        emit breakpointsChanged();
    }
}

// ---------------------------------------------------------------- fichier

void Workspace::loadSession()
{
    sessionPath_.clear();
    lastSessionJson_.clear();
    patches_.clear();
    patchedBytes_.clear();
    savedPatches_.clear();
    labels_.clear();
    graphLayouts_.clear();
    localNames_.clear();
    localTypes_.clear();
    programTypes_.clear();
    addressTypes_.clear();
    watches_.clear();
    breakpoints_.clear();
    pendingBreakpoints_.clear();
    snapshotModules();

    // Chemin de l'exécutable : module principal.
    QString exe;
    for (auto& m : modules_)
        if (m.name == proc_->name()) exe = QString::fromStdString(m.path);
    if (exe.isEmpty()) exe = QString::fromStdString(proc_->name());
    // --headless : sessions dans un dossier temporaire (ni restaurées ni enregistrées chez l'utilisateur).
    const QString isolated = qApp ? qApp->property("dollydbg.sessionsDir").toString() : QString();
    const QString dir = !isolated.isEmpty() ? isolated
                                            : QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) + QStringLiteral("/DollyDbg/sessions");
    const QString hash = QString::fromLatin1(QCryptographicHash::hash(exe.toUtf8(), QCryptographicHash::Sha1).toHex().left(10));
    sessionPath_ = QStringLiteral("%1/%2-%3.json").arg(dir, QFileInfo(exe).fileName(), hash);

    QFile f(sessionPath_);
    if (!f.open(QIODevice::ReadOnly)) {
        emit watchesChanged();
        applyLabels();
        emit patchesChanged();
        return;
    }
    const QJsonObject root = QJsonDocument::fromJson(f.readAll()).object();
    if (root.value("format").toString() != QLatin1String("dollydbg-session")) {
        log(tr("Session illisible : %1").arg(sessionPath_));
        emit watchesChanged();
        applyLabels();
        emit patchesChanged();
        return;
    }
    {
        // Notes fusionnées dans la table sans la marquer modifiée.
        QSignalBlocker block(table_);
        for (const QJsonValue& v : root.value("comments").toArray()) {
            const QJsonObject o = v.toObject();
            const QString addr = o.value("address").toString();
            const bool exists = std::any_of(table_->comments().begin(), table_->comments().end(),
                                            [&](const CheatTableModel::Note& n) { return n.address == addr; });
            if (!exists) table_->setComment(addr, o.value("text").toString());
        }
        for (const QJsonValue& v : root.value("bookmarks").toArray()) {
            const QJsonObject o = v.toObject();
            const QString addr = o.value("address").toString();
            const bool exists = std::any_of(table_->bookmarks().begin(), table_->bookmarks().end(),
                                            [&](const CheatTableModel::Note& n) { return n.address == addr; });
            if (!exists) table_->addBookmark(addr, o.value("name").toString());
        }
    }
    emit table_->notesChanged();
    for (const QJsonValue& v : root.value("labels").toArray()) {
        const QJsonObject o = v.toObject();
        labels_[o.value("address").toString()] = o.value("name").toString();
    }
    for (const QJsonValue& v : root.value("breakpoints").toArray()) {
        const QJsonObject o = v.toObject();
        SavedBreakpoint b;
        b.address = o.value("address").toString();
        b.kind = o.value("kind").toInt();
        b.length = o.value("length").toInt(1);
        b.action = o.value("action").toInt();
        b.hardware = o.value("hardware").toBool();
        b.enabled = o.value("enabled").toBool(true);
        b.condition = o.value("condition").toString();
        b.assignments = o.value("assignments").toString();
        b.logMessage = o.value("logMessage").toString();
        pendingBreakpoints_ << b;
    }
    breakpoints_ = pendingBreakpoints_;
    for (const QJsonValue& v : root.value("graphLayouts").toArray()) {
        const QJsonObject o = v.toObject();
        QMap<qulonglong, QPointF> blocks;
        for (const QJsonValue& b : o.value("blocks").toArray()) {
            const QJsonObject bo = b.toObject();
            bool ok = false;
            const qulonglong off = bo.value("offset").toString().toULongLong(&ok, 16);
            const QPointF d(bo.value("dx").toDouble(), bo.value("dy").toDouble());
            if (ok && d.manhattanLength() >= 1) blocks[off] = d;
        }
        if (!blocks.isEmpty()) graphLayouts_[o.value("function").toString()] = blocks;
    }
    for (const QJsonValue& v : root.value("localNames").toArray()) {
        const QJsonObject o = v.toObject(), names = o.value("names").toObject(), types = o.value("types").toObject();
        for (auto it = names.begin(); it != names.end(); ++it) localNames_[o.value("function").toString()][it.key()] = it.value().toString();
        for (auto it = types.begin(); it != types.end(); ++it) localTypes_[o.value("function").toString()][it.key()] = it.value().toString();
    }
    const QJsonObject types = root.value("types").toObject(), typed = types.value("addresses").toObject();
    programTypes_ = types.value("declarations").toString();
    for (auto it = typed.begin(); it != typed.end(); ++it) addressTypes_[it.key()] = it.value().toString();
    for (const QJsonValue& v : root.value("watches").toArray()) {
        const QJsonObject o = v.toObject();
        const auto type = valueTypeFromId(o.value("type").toString().toStdString());
        if (const QString text = o.value("expression").toString(); !text.isEmpty()) watches_ << Watch{text, type ? static_cast<int>(*type) : -1};
    }
    emit watchesChanged();
    for (const QJsonValue& v : root.value("patches").toArray()) {
        const QJsonObject o = v.toObject();
        SavedPatch p{o.value("address").toString(), fromHex(o.value("original").toString()), fromHex(o.value("patched").toString())};
        if (!p.original.isEmpty() && p.original.size() == p.patched.size()) savedPatches_ << p;
    }
    applyLabels();
    if (const int present = adoptPresentPatches())
        log(tr("%n patch(s) de la session déjà présent(s) dans le programme (fichier patché ?) : comptés comme appliqués.", nullptr, present));
    emit patchesChanged();
    const int notes = root.value("comments").toArray().size() + root.value("bookmarks").toArray().size();
    log(tr("Session chargée : %1 note(s), %2 étiquette(s), %3 point(s) d'arrêt, %4 patch(s) à réappliquer.")
            .arg(notes)
            .arg(labels_.size())
            .arg(pendingBreakpoints_.size())
            .arg(savedPatches_.size()));
}

bool Workspace::saveSession(QString* error)
{
    refreshProgramIdentity();
    if (sessionPath_.isEmpty()) return true;
    snapshotModules();
    snapshotBreakpoints();
    QJsonObject root;
    root["format"] = "dollydbg-session";
    root["version"] = kSessionVersion;
    root["program"] = QString::fromStdString(proc_->name());

    QJsonArray comments, bookmarks, labels, bps, patches, layouts;
    for (auto& n : table_->comments()) comments.append(QJsonObject{{"address", n.address}, {"text", n.text}});
    for (auto& n : table_->bookmarks()) bookmarks.append(QJsonObject{{"address", n.address}, {"name", n.text}});
    for (auto it = labels_.cbegin(); it != labels_.cend(); ++it) labels.append(QJsonObject{{"address", it.key()}, {"name", it.value()}});
    for (const SavedBreakpoint& b : std::as_const(breakpoints_)) {
        if (!b.address.startsWith('"')) continue; // hors module : sans valeur à la prochaine exécution
        QJsonObject o{{"address", b.address}, {"kind", b.kind}, {"length", b.length}, {"hardware", b.hardware}, {"enabled", b.enabled}};
        if (b.action) o["action"] = b.action;
        if (!b.condition.isEmpty()) o["condition"] = b.condition;
        if (!b.assignments.isEmpty()) o["assignments"] = b.assignments;
        if (!b.logMessage.isEmpty()) o["logMessage"] = b.logMessage;
        bps.append(o);
    }
    // Patchs appliqués : octets d'origine et octets actuels (lus pendant que le processus vit encore).
    for (auto& [a, orig] : patches_) {
        std::vector<uint8_t> cur(orig.size());
        if (!proc_->isOpen() || !proc_->isAlive() || !proc_->readExact(a, cur.data(), cur.size())) {
            // Programme déjà terminé : octets relevés quand il vivait.
            const auto known = patchedBytes_.find(a);
            if (known == patchedBytes_.end() || known->second.size() != orig.size()) continue;
            cur = known->second;
        }
        const QString expr = addressExpression(a);
        if (!expr.startsWith('"')) continue;
        patches.append(QJsonObject{{"address", expr}, {"original", hexBytes(toBytes(orig))}, {"patched", hexBytes(toBytes(cur))}});
    }
    for (auto it = graphLayouts_.cbegin(); it != graphLayouts_.cend(); ++it) {
        if (!it.key().startsWith('"')) continue; // hors module : sans valeur à la prochaine exécution
        QJsonArray blocks;
        for (auto b = it.value().cbegin(); b != it.value().cend(); ++b)
            blocks.append(QJsonObject{{"offset", QString::number(b.key(), 16).toUpper()}, {"dx", qRound(b.value().x())}, {"dy", qRound(b.value().y())}});
        layouts.append(QJsonObject{{"function", it.key()}, {"blocks", blocks}});
    }
    for (const SavedPatch& p : std::as_const(savedPatches_))
        patches.append(QJsonObject{{"address", p.address}, {"original", hexBytes(p.original)}, {"patched", hexBytes(p.patched)}});

    QJsonArray locals;
    const auto object = [](const QMap<QString, QString>& map) {
        QJsonObject o;
        for (auto it = map.cbegin(); it != map.cend(); ++it) o[it.key()] = it.value();
        return o;
    };
    QSet<QString> functions;
    for (auto it = localNames_.cbegin(); it != localNames_.cend(); ++it) functions << it.key();
    for (auto it = localTypes_.cbegin(); it != localTypes_.cend(); ++it) functions << it.key();
    QStringList ordered(functions.cbegin(), functions.cend());
    ordered.sort();
    for (const QString& f : std::as_const(ordered))
        if (f.startsWith('"')) locals.append(QJsonObject{{"function", f}, {"names", object(localNames_.value(f))}, {"types", object(localTypes_.value(f))}});
    QMap<QString, QString> typed = addressTypes_;
    typed.removeIf([](const auto& it) { return !it.key().startsWith('"'); });
    const bool noTypes = programTypes_.isEmpty() && typed.isEmpty();

    const bool empty = comments.isEmpty() && bookmarks.isEmpty() && labels.isEmpty() && bps.isEmpty() && patches.isEmpty() &&
                       layouts.isEmpty() && locals.isEmpty() && noTypes && watches_.isEmpty();
    if (empty && !QFile::exists(sessionPath_)) return true; // rien à retenir
    root["comments"] = comments;
    root["bookmarks"] = bookmarks;
    root["labels"] = labels;
    root["breakpoints"] = bps;
    root["patches"] = patches;
    root["graphLayouts"] = layouts;
    root["localNames"] = locals;
    QJsonArray watches;
    for (const Watch& w : std::as_const(watches_)) {
        QJsonObject o{{"expression", w.expression}};
        if (w.type >= 0) o["type"] = QString::fromLatin1(valueTypeId(static_cast<ValueType>(w.type)));
        watches.append(o);
    }
    if (!watches.isEmpty()) root["watches"] = watches;
    if (!noTypes) root["types"] = QJsonObject{{"declarations", programTypes_}, {"addresses", object(typed)}};

    // Enregistrée au fil des modifications : le fichier n'est réécrit que si son contenu change.
    const QByteArray json = QJsonDocument(root).toJson();
    if (json == lastSessionJson_ && QFile::exists(sessionPath_)) return true;
    QDir().mkpath(QFileInfo(sessionPath_).absolutePath());
    QSaveFile f(sessionPath_);
    if (!f.open(QIODevice::WriteOnly) || f.write(json) < 0 || !f.commit()) {
        if (error) *error = tr("Session non enregistrée (%1) : %2").arg(sessionPath_, f.errorString());
        return false;
    }
    lastSessionJson_ = json;
    return true;
}
