#pragma once

#include <QJsonObject>
#include <QStringList>
#include <memory>

class QProcess;
class QTemporaryDir;

// Une importation en lecture seule. La copie de la requête garde le projet temporaire en vie.
struct GhidraJob {
    static QString executable();
    bool prepare(const QString& bundledScript, QString& error);
    void configure(QProcess& process, const QString& binary, const QStringList& analysisOptions,
                   const QStringList& scriptArgs) const;
    QJsonObject report(QProcess& process, qint64 limit, QString& error) const;

    QString program, script;
    std::shared_ptr<QTemporaryDir> project;
};
