// Résolution locale des lignes et des déclarations d’un cadre de pile.
#pragma once

#include <QJsonObject>
#include <QString>
#include "ghidrajob.h"

class QProcess;
class Workspace;

struct FrameLookup {
    static bool supports(const QString& tool);
    static QString executable(const QString& tool);
    static void terminate(QProcess& process);
    bool prepare(Workspace& ws, const QString& tool, const QJsonObject& args, QString& error);
    void configure(QProcess& process) const;
    QString result(QProcess& process) const;
    int timeoutMs() const { return ghidra ? 60000 : 5000; }

    QString program, path, frameLabel;
    quint64 objectAddress = 0, fileOffset = 0;
    bool ghidra = false;
    GhidraJob job;
};
