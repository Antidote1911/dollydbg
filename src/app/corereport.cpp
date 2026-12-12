#include "corereport.h"

#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QStandardPaths>
#include <QtEndian>

QString CoreReport::executable()
{
#ifdef Q_OS_LINUX
    return QStandardPaths::findExecutable("gdb");
#else
    return {};
#endif
}

bool CoreReport::isCore(const QString& path)
{
    if (!QFileInfo(path).isFile()) return false;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return false;
    const QByteArray h = file.read(64);
    if (h.size() < 52 || !h.startsWith("\x7f" "ELF") || h[5] != 1 || h[6] != 1 ||
        qFromLittleEndian<quint16>(h.constData() + 16) != 4) return false;
    const auto machine = qFromLittleEndian<quint16>(h.constData() + 18);
    return (h[4] == 1 && (machine == 3 || machine == 62)) || (h[4] == 2 && h.size() == 64 && machine == 62);
}

void CoreReport::configure(QProcess& process) const
{
    // GDB reste silencieux ; seul ce rapport structuré est transmis au modèle.
    static const QString inspect = QStringLiteral(R"(python
import gdb, json, os, signal
thread = gdb.selected_thread()
if thread is None:
    raise gdb.GdbError("no selected thread in core")
pid, lwp, _ = thread.ptid
report = dict(pid=pid, selected_tid=lwp or None, thread_count=len(gdb.selected_inferior().threads()), signal_number=None, signal_name=None)
try:
    signo = int(gdb.parse_and_eval("$_siginfo.si_signo"))
    if signo > 0:
        report["signal_number"] = signo
        report["signal_name"] = signal.Signals(signo).name
except (gdb.error, ValueError, TypeError):
    pass
os.write(1, json.dumps(report).encode("ascii"))
)");
    process.setProgram(executable());
    process.setStandardInputFile(QProcess::nullDevice());
    process.setStandardErrorFile(QProcess::nullDevice());
    process.setWorkingDirectory("/");
    auto env = QProcessEnvironment::systemEnvironment();
    env.insert("DEBUGINFOD_URLS", "");
    env.insert("PYTHONNOUSERSITE", "1");
    env.remove("PYTHONPATH");
    process.setProcessEnvironment(env);
    process.setArguments({"--nx", "--batch-silent", "-iex", "set auto-load off", "-iex", "set auto-solib-add off",
                          "-iex", "set sysroot /dev/null", "--core=" + path, "-ex", inspect});
}

QString CoreReport::result(QProcess& process) const
{
    const auto data = QJsonDocument::fromJson(process.readAllStandardOutput());
    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0 ||
        data.object().value("thread_count").toInt() < 1)
        return "error: GDB could not read thread information from this core (GDB with Python support required)";
    return QString::fromUtf8(data.toJson(QJsonDocument::Compact));
}
