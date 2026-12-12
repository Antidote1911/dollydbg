#include "framelookup.h"
#include "callstack.hpp"
#include "workspace.h"

#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QProcess>
#include <QStandardPaths>
#ifdef Q_OS_LINUX
#include <signal.h>
#include <unistd.h>
#endif

bool FrameLookup::supports(const QString& tool)
{
    return tool == "source_location" || tool == "ghidra_signature";
}

QString FrameLookup::executable(const QString& tool)
{
#ifdef Q_OS_LINUX
    if (!cm::SourceLines::available()) return {};
    if (tool == "ghidra_signature") return GhidraJob::executable();
    if (tool == "source_location" && !qEnvironmentVariableIsSet("DOLLYDBG_AI_NOSYMBOLIZER"))
        return QStandardPaths::findExecutable(QStringLiteral("llvm-symbolizer"));
#else
    Q_UNUSED(tool);
#endif
    return {};
}

bool FrameLookup::prepare(Workspace& ws, const QString& tool, const QJsonObject& args, QString& error)
{
    ghidra = tool == "ghidra_signature";
    program = executable(tool);
    if (program.isEmpty()) { error = ghidra ? "error: local Ghidra unavailable" : "error: local ELF symbolization unavailable"; return false; }
    if (!ws.stopped()) { error = "error: a stopped debugger is required"; return false; }
    const int index = args.isEmpty() ? 0 : args.value("frame").toInt(-1);
    if (args.size() > 1 || index < 0 || index > 23) {
        error = "error: expected only an optional integer frame from 0 to 23";
        return false;
    }
    auto* dbg = ws.debugger();
    const auto stop = dbg->lastStop();
    if (!stop) { error = "error: no stop event"; return false; }
    quint64 pc = stop->address;
    if (index > 0) {
        const auto regs = dbg->registers(stop->threadId);
        if (!regs || regs->rip != pc) { error = "error: stop registers unavailable or changed"; return false; }
        const auto frames = cm::callStack(ws.process(), ws.symbols(), *regs, index + 1);
        if (size_t(index) >= frames.size() || !frames[index].callSite) { error = "error: caller instruction unavailable"; return false; }
        pc = frames[index].callSite;
        if (!frames[index].confirmed) frameLabel = " (probable caller)";
    }
    const auto module = ws.process().moduleAt(pc);
    if (!module || module->path.empty()) { error = "error: no file-backed module for this frame"; return false; }
    path = QString::fromStdString(module->path);
    if (!QFileInfo(path).isAbsolute() || !QFileInfo(path).isFile()) { error = "error: mapped module file unavailable"; return false; }
#ifdef Q_OS_LINUX
    const auto offset = ws.process().codeFileOffset(pc, module->path);
    const auto address = offset ? cm::SourceLines::elfCodeAddress(module->path, *offset) : std::nullopt;
    if (!address) { error = "error: no matching executable ELF segment"; return false; }
    objectAddress = *address;
    fileOffset = *offset;
#endif
    frameLabel = QStringLiteral("thread %1, frame #%2%3, runtime PC 0x%4, %5 (object 0x%6)")
                     .arg(stop->threadId).arg(index).arg(frameLabel).arg(pc, 0, 16).arg(QFileInfo(path).fileName()).arg(objectAddress, 0, 16);
    if (ghidra && !job.prepare("DollyDbgFrameSignature.java", error)) return false;
    return true;
}

void FrameLookup::configure(QProcess& process) const
{
    if (ghidra) {
        job.configure(process, path, {"-noanalysis"}, {QString::number(fileOffset, 16)});
        return;
    }
    process.setProgram(program);
    process.setStandardInputFile(QProcess::nullDevice());
    auto env = QProcessEnvironment::systemEnvironment();
    env.remove("LLVM_SYMBOLIZER_OPTS");
    env.remove("DEBUGINFOD_URLS");
    process.setProcessEnvironment(env);
    process.setArguments({"--inlines", "--output-style=JSON", "--obj=" + path, QStringLiteral("0x%1").arg(objectAddress, 0, 16)});
}

void FrameLookup::terminate(QProcess& process)
{
    if (process.state() == QProcess::NotRunning) return;
#ifdef Q_OS_LINUX
    if (process.childProcessModifier() && process.processId() > 0)
        ::kill(-pid_t(process.processId()), SIGKILL);
#endif
    process.kill();
}

QString FrameLookup::result(QProcess& process) const
{
    if (ghidra) {
        QString error;
        const auto fields = job.report(process, 65536, error);
        if (!error.isEmpty()) return error;
        if (!fields.value("parameters").isArray() || !fields.value("return_type").isString())
            return "error: unexpected Ghidra signature report";
        return "Ghidra (DWARF declaration), " + frameLabel + "\n" + QString::fromUtf8(QJsonDocument(fields).toJson(QJsonDocument::Compact));
    }
    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0)
        return QStringLiteral("error: llvm-symbolizer failed: %1").arg(QString::fromLocal8Bit(process.readAllStandardError()).trimmed().left(300));
    const auto rows = QJsonDocument::fromJson(process.readAllStandardOutput()).array();
    if (rows.size() != 1 || !rows.first().toObject()["Symbol"].isArray()) return "error: unexpected llvm-symbolizer output";
    QStringList lines;
    const auto symbols = rows.first().toObject()["Symbol"].toArray();
    for (const auto& value : symbols) {
        const auto row = value.toObject();
        const int line = row["Line"].toInt();
        const QString file = row["FileName"].toString();
        if (line <= 0 || file.isEmpty() || file == "??") continue;
        lines << QStringLiteral("%1 at %2:%3").arg(row["FunctionName"].toString(), file).arg(line);
        if (lines.size() == 32) break;
    }
    if (lines.isEmpty()) return "error: no source lines available for " + frameLabel;
    return "llvm-symbolizer: " + frameLabel + "\nSource chain (innermost first):\n" + lines.join('\n');
}
