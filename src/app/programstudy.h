#pragma once

#include "ghidrajob.h"

class Workspace;

struct ProgramStudyCache {
    QString path;
    qint64 size = -1;
    qint64 modified = 0;
    QJsonObject report;
};

struct ProgramStudy {
    explicit ProgramStudy(ProgramStudyCache& cache) : cache(cache) {}
    // Résultat immédiat (cache ou erreur), vide si Ghidra doit être lancé.
    QString prepare(Workspace& ws, const QJsonObject& args, bool refresh = false);
    void configure(QProcess& process) const;
    QString result(QProcess& process) const;
    static QString sizeAnswer(const QString& result, bool french);
    static constexpr int timeoutMs() { return 100000; }

private:
    QString answer(bool reused) const;
    ProgramStudyCache& cache;
    QString path, function;
    qint64 size = -1, modified = 0;
    GhidraJob job;
};
