#include "learnedfunctions.h"

#include "functionfinder.h"
#include "i18n.hpp"
#include "process.hpp"

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUrl>

#include <algorithm>

using namespace cm;

namespace {
constexpr int kFormat = 1;
} // namespace

namespace learnedfunctions {

QString folder()
{
    const QString other = qEnvironmentVariable("DOLLYDBG_LEARNED_DIR");
    return other.isEmpty() ? QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) + QStringLiteral("/DollyDbg/functions") : other;
}

QList<LearnedBase> all()
{
    QList<LearnedBase> out;
    const QDir dir(folder());
    for (const QFileInfo& i : dir.entryInfoList({QStringLiteral("*.fid")}, QDir::Files, QDir::Name | QDir::IgnoreCase)) {
        QFile f(i.filePath());
        if (!f.open(QIODevice::ReadOnly)) continue;
        const QJsonObject head = QJsonDocument::fromJson(f.readLine(4096)).object();
        if (head.value("format").toInt() != kFormat) continue;
        out.append({head.value("name").toString(), i.filePath(), head.value("bits").toInt(64), head.value("functions").toInt(), head.value("library").toBool()});
    }
    return out;
}

bool forget(const LearnedBase& base) { return QFile::remove(base.path); }

QByteArray content(const QByteArray& file) { return file.mid(file.indexOf('\n') + 1); }

LearnedBase learn(const Process& process, const ModuleAnalysis& analysis, const QString& name, bool library, const QMap<uint64_t, QString>& labels,
                  const std::atomic<bool>& cancel, QString& error)
{
    LearnedBase out;
    out.name = name.simplified();
    out.bits = process.codeIs64(analysis.module.base) ? 64 : 32;
    out.library = library;
    if (out.name.isEmpty()) {
        error = QString::fromUtf8(T("Donnez un nom à cette base."));
        return out;
    }
    QJsonObject question = engineQuestion(process, analysis);
    QJsonArray names;
    for (const AnalyzedFunction& f : analysis.functions) {
        // Les noms d'office (point d'entrée, main retrouvé…) n'apprennent rien ; ceux d'une autre base restent à elle.
        const QString label = labels.value(f.start);
        if (!label.isEmpty()) names.append(QJsonArray{static_cast<qint64>(f.start), label});
        else if (f.named() && !f.deduced && !f.name.ends_with("@plt")) names.append(QJsonArray{static_cast<qint64>(f.start), QString::fromStdString(f.name)});
    }
    if (names.isEmpty()) {
        error = QString::fromUtf8(T("Ce module n'a aucune fonction nommée : il faut ses symboles (DWARF, PDB) ou vos étiquettes."));
        return out;
    }
    question["learn"] = names;
    question["name"] = out.name;
    const QJsonObject answer = askEngine(process, analysis, question, cancel);
    error = answer.value("error").toString();
    const int count = answer.value("count").toInt();
    if (!error.isEmpty()) return out;
    if (!count) {
        error = QString::fromUtf8(T("Les fonctions nommées de ce module sont trop courtes pour être reconnues ailleurs."));
        return out;
    }
    QDir().mkpath(folder());
    out.path = folder() + QLatin1Char('/') + QString::fromLatin1(QUrl::toPercentEncoding(out.name, " ")) + QStringLiteral(".x%1.fid").arg(out.bits == 64 ? 64 : 86);
    QSaveFile f(out.path);
    const QJsonObject head{{"format", kFormat}, {"name", out.name}, {"bits", out.bits}, {"functions", count}, {"library", library}};
    if (!f.open(QIODevice::WriteOnly) || f.write(QJsonDocument(head).toJson(QJsonDocument::Compact) + '\n') < 0 ||
        f.write(QByteArray::fromBase64(answer.value("base").toString().toLatin1())) < 0 || !f.commit()) {
        error = f.errorString();
        return out;
    }
    out.functions = count;
    return out;
}

} // namespace learnedfunctions
