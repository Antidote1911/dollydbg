#include "ghidrajob.h"

#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QProcess>
#include <QSettings>
#include <QStandardPaths>
#include <QTemporaryDir>
#ifdef Q_OS_LINUX
#include <unistd.h>
#endif

QString GhidraJob::executable()
{
#ifdef Q_OS_LINUX
    if (qEnvironmentVariableIsSet("DOLLYDBG_AI_NOGHIDRA")) return {};
    QString root = qEnvironmentVariable("GHIDRA_INSTALL_DIR");
    if (root.isEmpty()) root = QSettings().value("ghidra/dir").toString(); // choisi dans le décompilateur
    if (!root.isEmpty()) return QStandardPaths::findExecutable(QDir(root).absoluteFilePath("support/analyzeHeadless"));
    const QString inPath = QStandardPaths::findExecutable("analyzeHeadless");
    return inPath.isEmpty() ? QStandardPaths::findExecutable("/opt/ghidra/support/analyzeHeadless") : inPath;
#else
    return {};
#endif
}

bool GhidraJob::prepare(const QString& bundledScript, QString& error)
{
    program = executable();
    if (program.isEmpty()) { error = "error: local Ghidra unavailable"; return false; }
    script = bundledScript;
    project = std::make_shared<QTemporaryDir>();
    if (!project->isValid() || !QDir(project->path()).mkdir("scripts") ||
        !QFile::copy(":/ghidra/" + script, project->filePath("scripts/" + script))) {
        error = "error: cannot prepare temporary Ghidra project";
        return false;
    }
    return true;
}

void GhidraJob::configure(QProcess& process, const QString& binary, const QStringList& analysisOptions,
                          const QStringList& scriptArgs) const
{
#ifdef Q_OS_LINUX
    // Le lanceur et sa JVM doivent pouvoir être annulés ensemble.
    process.setChildProcessModifier([] { ::setpgid(0, 0); });
#endif
    process.setProgram(program);
    process.setStandardInputFile(QProcess::nullDevice());
    process.setWorkingDirectory(project->path());
    process.setProcessChannelMode(QProcess::MergedChannels);
    process.setStandardOutputFile(project->filePath("launcher.log"));
    QStringList args{project->path(), "study", "-readOnly", "-import", binary};
    args << analysisOptions << "-scriptPath" << project->filePath("scripts") << "-postScript"
         << script << scriptArgs << project->filePath("report.json");
    process.setArguments(args);
}

QJsonObject GhidraJob::report(QProcess& process, qint64 limit, QString& error) const
{
    QFile file(project->filePath("report.json"));
    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0 || !file.open(QIODevice::ReadOnly)) {
        QFile log(project->filePath("launcher.log"));
        QString detail;
        if (log.open(QIODevice::ReadOnly)) {
            log.seek(qMax<qint64>(0, log.size() - 1500));
            detail = QString::fromLocal8Bit(log.readAll()).trimmed();
        }
        error = "error: Ghidra did not produce a report. " + detail;
        return {};
    }
    if (file.size() > limit) { error = "error: Ghidra report exceeds size limit"; return {}; }
    const auto fields = QJsonDocument::fromJson(file.readAll()).object();
    if (fields.isEmpty()) error = "error: invalid Ghidra report";
    else if (fields.contains("error")) error = "error: Ghidra: " + fields.value("error").toString();
    return fields;
}
