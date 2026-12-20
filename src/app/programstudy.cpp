#include "programstudy.h"
#include "packer.h"
#include "workspace.h"

#include <QDateTime>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>

QString ProgramStudy::sizeAnswer(const QString& result, bool french)
{
    const auto report = QJsonDocument::fromJson(result.toUtf8()).object();
    const auto query = report.value("query").toString();
    const int count = report.value("match_count").toInt(-1);
    const auto matches = report.value("matches").toArray();
    if (count < 0 || (count > 0 && matches.isEmpty())) {
        const QString reason = result.startsWith("error:") ? result.mid(6).trimmed() : QStringLiteral("ghidra_program");
        return french ? QStringLiteral("Mesure indisponible (%1).").arg(reason)
                      : QStringLiteral("Size unavailable (%1).").arg(reason);
    }
    if (count == 0)
        return french ? QStringLiteral("Aucune correspondance pour `%1` dans l’index Ghidra.").arg(query)
                      : QStringLiteral("No match for `%1` in the Ghidra index.").arg(query);
    if (count > 1) {
        QStringList choices;
        for (const auto& match : matches) {
            const auto row = match.toObject();
            choices << row.value("id").toString() + " " + row.value("qualified_name").toString();
        }
        return (french ? QStringLiteral("%1 correspondances pour `%2`. Quel ID veux-tu mesurer ? (%3)")
                       : QStringLiteral("%1 matches for `%2`. Which ID should I measure? (%3)"))
            .arg(count).arg(query, choices.join(", "));
    }
    const auto row = matches.first().toObject();
    const qint64 bytes = row.value("body_bytes").toInteger(-1);
    if (bytes < 0)
        return french ? QStringLiteral("Taille indisponible pour `%1` dans l’index Ghidra.").arg(query)
                      : QStringLiteral("Size unavailable for `%1` in the Ghidra index.").arg(query);
    return (french ? QStringLiteral("Ghidra mesure %1 octet%2 pour `%3`.")
                   : QStringLiteral("Ghidra reports %1 byte%2 for `%3`."))
        .arg(bytes).arg(bytes == 1 ? "" : "s", row.value("qualified_name").toString());
}

QString ProgramStudy::prepare(Workspace& ws, const QJsonObject& args, bool refresh)
{
    if (!args.isEmpty()) {
        function = args.value("function").toString().trimmed();
        if (args.size() != 1 || function.isEmpty() || function.size() > 512)
            return "error: expected an optional function name or ID";
    }
    if (GhidraJob::executable().isEmpty()) return "error: local Ghidra unavailable";
    const auto module = ws.process().mainModule();
    if (!module) return "error: no main module available for analysis";
    if (module->path.empty())
        return "error: the program was unpacked in memory and its image has no file for Ghidra; use list_functions, "
               "list_strings, find_verdict and disassemble, which read the unpacked image";
    const QFileInfo target(QString::fromStdString(module->path));
    path = target.canonicalFilePath();
    if (path.isEmpty() || !target.isFile() || !target.isReadable()) return "error: main module file unavailable";
    size = target.size();
    modified = target.lastModified().toMSecsSinceEpoch();
    if (cache.path != path || cache.size != size || cache.modified != modified) cache = {};
    if (!refresh && !cache.report.isEmpty()) return answer(true);
    QString error;
    job.prepare("DollyDbgProgramStudy.java", error);
    return error;
}

void ProgramStudy::configure(QProcess& process) const
{
    job.configure(process, path, {"-analysisTimeoutPerFile", "75", "-max-cpu", "2"}, {});
}

QString ProgramStudy::result(QProcess& process) const
{
    QString error;
    const auto report = job.report(process, 32 * 1024 * 1024, error);
    if (!error.isEmpty()) return error;
    if (!report.value("index").isArray() || !report.value("function_count").isDouble())
        return "error: incomplete Ghidra program report";
    const QFileInfo current(path);
    if (!current.isFile() || current.size() != size || current.lastModified().toMSecsSinceEpoch() != modified)
        return "error: executable changed during Ghidra analysis";
    cache = {path, size, modified, report};
    return answer(false);
}

QString ProgramStudy::answer(bool reused) const
{
    QJsonObject out = cache.report;
    const QJsonArray rows = out.take("index").toArray();
    const QString origin = QFileInfo(path).fileName();
    if (function.isEmpty()) {
        // Afficher d'abord les noms reconnus, puis les noms générés s'il reste de la place.
        QStringList named, generated;
        for (const auto& value : rows) {
            const auto row = value.toObject();
            if (row.value("thunk").toBool()) continue;
            auto& sample = row.value("generated_name").toBool() ? generated : named;
            if (sample.size() < 24) sample << row.value("qualified_name").toString();
        }
        out.insert("function_sample", QJsonArray::fromStringList((named + generated).mid(0, 24)));
    } else {
        QJsonArray matches;
        int count = 0;
        for (const auto& value : rows) {
            const auto row = value.toObject();
            if (row.value("name") != function && row.value("qualified_name") != function && row.value("id") != function) continue;
            ++count;
            if (matches.size() < 8) matches.append(row);
        }
        out = {{"query", function}, {"matches", matches}, {"match_count", count},
               {"function_count", cache.report.value("function_count")}, {"analysis_timed_out", cache.report.value("analysis_timed_out")}};
    }
    out.insert("indexed_count", rows.size());
    out.insert("binary", origin);
    if (const QString packer = detectPacker(path); !packer.isEmpty())
        out.insert("packer", packer + ": the file is compressed, so these functions are only the unpacking stub, not the real program");
    out.insert("cache_hit", reused);
    return QString::fromUtf8(QJsonDocument(out).toJson(QJsonDocument::Compact));
}
