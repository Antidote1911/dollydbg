#include "pluginloader.h"

#include "dollydebugplugin.h"
#include "toolregistry.h"

#include <QCoreApplication>
#include <QDir>
#include <QLibrary>
#include <QPluginLoader>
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
const QList<PluginRecord>& loaded() { return records(); }

QStringList searchPaths()
{
    QStringList dirs;
    const QString env = qEnvironmentVariable("DOLLYDEBUG_PLUGIN_PATH");
    if (!env.isEmpty()) dirs += env.split(QDir::listSeparator(), Qt::SkipEmptyParts);
    const QString data = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (!data.isEmpty()) dirs << data + QStringLiteral("/plugins");
    const QString app = QCoreApplication::applicationDirPath();
    dirs << app + QStringLiteral("/plugins") << QDir::cleanPath(app + QStringLiteral("/../lib/dollydebug/plugins"));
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
            QPluginLoader loader(r.file);
            QObject* obj = loader.instance();
            auto* p = qobject_cast<DollydebugPlugin*>(obj);
            if (!obj) r.error = loader.errorString();
            else if (!p) r.error = QCoreApplication::translate("plugins", "ce n'est pas un greffon Dollydebug");
            else if (p->apiVersion() != DOLLYDEBUG_PLUGIN_API)
                r.error = QCoreApplication::translate("plugins", "interface %1, Dollydebug attend %2")
                              .arg(p->apiVersion())
                              .arg(DOLLYDEBUG_PLUGIN_API);
            if (!r.error.isEmpty()) {
                if (obj) loader.unload();
                records().append(r);
                continue;
            }
            r.name = p->name();
            r.description = p->description();
            r.version = p->version();
            const qsizetype before = tools::all().size();
            p->registerTools();
            for (qsizetype i = before; i < tools::all().size(); ++i) r.tools << tools::all()[i].id;
            records().append(r);
        }
    }
}

} // namespace plugins
