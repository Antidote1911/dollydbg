// Diagnostic hors ligne d'un core ELF x86 sélectionné par l'utilisateur.
#pragma once

#include <QString>

class QProcess;

struct CoreReport {
    QString path;
    static QString executable();
    static bool isCore(const QString& path);
    static constexpr int timeoutMs() { return 10000; }
    void configure(QProcess& process) const;
    QString result(QProcess& process) const;
};
