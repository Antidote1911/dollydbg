#include "pluginloader.h"

#include "dollydbgplugin.h"
#include "toolregistry.h"

#include <QCoreApplication>
#include <QDir>
#include <QLibrary>
#include <QPluginLoader>
#include <QSettings>
#include <QSet>
#include <QStandardPaths>

namespace plugins {
namespace {
QList<PluginRecord>& records()
{
    static QList<PluginRecord> list;
    return list;
}
bool g_enabled = true;
} // namespace

void setEnabled(bool enabled) { g_enabled = enabled; }
bool pluginEnabled(const QString& file) { return !QSettings().value("plugins/disabled").toStringList().contains(file); }
void setPluginEnabled(const QString& file, bool enabled)
{
    QSettings s;
    QStringList disabled = s.value("plugins/disabled").toStringList();
    disabled.removeAll(file);
    if (!enabled) disabled.append(file);
    s.setValue("plugins/disabled", disabled);
}
const QList<PluginRecord>& loaded() { return records(); }

QStringList searchPaths()
{
    QStringList dirs;
    const QString env = qEnvironmentVariable("DOLLYDBG_PLUGIN_PATH");
    if (!env.isEmpty()) dirs += env.split(QDir::listSeparator(), Qt::SkipEmptyParts);
    // Dossier de l'utilisateur (sauf --clean-settings) : ~/.local/share/DollyDbg/plugins, ou l'ancien
    // emplacement (AppDataLocation, « DollyDbg » deux fois sous Linux).
    if (!qApp || qApp->property("dollydbg.dataDir").toString().isEmpty()) {
        const QString data = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
        if (!data.isEmpty()) dirs << data + QStringLiteral("/DollyDbg/plugins");
        const QString old = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
        if (!old.isEmpty()) dirs << old + QStringLiteral("/plugins");
    }
    const QString app = QCoreApplication::applicationDirPath();
    dirs << app + QStringLiteral("/plugins") << QDir::cleanPath(app + QStringLiteral("/../lib/dollydbg/plugins"));
    dirs.removeDuplicates();
    return dirs;
}

void loadAll()
{
    static bool done = false;
    if (done || !g_enabled) return;
    done = true;
    QSet<QString> seen; // même greffon dans deux dossiers : le premier l'emporte
    for (const QString& dir : searchPaths()) {
        const QDir d(dir);
        if (!d.exists()) continue;
        for (const QFileInfo& fi : d.entryInfoList(QDir::Files, QDir::Name)) {
            if (!QLibrary::isLibrary(fi.fileName()) || seen.contains(fi.fileName())) continue;
            seen.insert(fi.fileName());
            PluginRecord r;
            r.file = fi.absoluteFilePath();
            if (!pluginEnabled(r.file)) {
                r.disabled = true;
                r.name = fi.completeBaseName();
                records().append(r);
                continue;
            }
            QPluginLoader loader(r.file);
            QObject* obj = loader.instance();
            auto* p = qobject_cast<DollyDbgPlugin*>(obj);
            if (!obj) r.error = loader.errorString();
            else if (!p) r.error = QCoreApplication::translate("plugins", "ce n'est pas un greffon DollyDbg");
            else if (p->apiVersion() != DOLLYDBG_PLUGIN_API)
                r.error = QCoreApplication::translate("plugins", "interface %1, DollyDbg attend %2")
                              .arg(p->apiVersion())
                              .arg(DOLLYDBG_PLUGIN_API);
            if (!r.error.isEmpty()) {
                if (obj) loader.unload();
                records().append(r);
                continue;
            }
            r.name = p->name();
            r.description = p->description();
            r.version = p->version();
            const qsizetype before = tools::all().size();
            tools::clearConflicts();
            p->registerTools();
            for (qsizetype i = before; i < tools::all().size(); ++i) r.tools << tools::all()[i].id;
            const QStringList conflicts = tools::conflicts();
            if (!conflicts.isEmpty())
                r.warning = QCoreApplication::translate("plugins", "outils ignorés (identifiant déjà utilisé) : %1").arg(conflicts.join(QStringLiteral(", ")));
            records().append(r);
        }
    }
}

} // namespace plugins
