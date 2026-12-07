// Outils du désassembleur : liste de résultats d'un parcours du code (références croisées,
// recherche d'instruction) et « quelles adresses cette instruction accède-t-elle ? ».
#pragma once

#include "disasm.hpp"
#include "types.hpp"
#include "watcher.hpp"

#include <QDialog>
#include <QFuture>

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <vector>

namespace cm {
class Process;
class SymbolTable;
}
class QLabel;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QTableWidget;

// Valeur lue à 'address' pour l'opérande mémoire de 'ins' (flottant pour movss, addsd…, entier sinon).
// 'size' 0 (lea) : nom de symbole ou chaîne de caractères pointée, s'il y en a.
QString memoryValueText(const cm::Process& proc, cm::SymbolTable* symbols, uint64_t address, const cm::Instruction& ins);
// Type de valeur à ajouter à la table pour l'opérande mémoire de 'ins'.
cm::ValueType memoryValueType(const cm::Instruction& ins);

// Parcourt le code d'un module en arrière-plan et liste les instructions retenues par 'match'.
class SweepResultsDialog : public QDialog {
    Q_OBJECT
public:
    SweepResultsDialog(cm::Process& proc, cm::SymbolTable* symbols, const QString& title, const std::string& module,
                       std::function<bool(const cm::Instruction&)> match, QWidget* parent = nullptr);
    ~SweepResultsDialog() override;

signals:
    void gotoAddress(uint64_t address);

private:
    void poll();
    void navigate(int delta);
    cm::Process& proc_;
    cm::SymbolTable* symbols_;
    QLabel* status_;
    QProgressBar* progress_;
    QTableWidget* table_;
    QPushButton* stop_;
    QFuture<void> future_;
    std::atomic<bool> cancel_{false};
    std::atomic<double> fraction_{0};
    std::atomic<bool> done_{false};
    std::mutex mtx_;
    std::vector<cm::Instruction> found_;
    size_t shown_ = 0;
    static constexpr size_t kLimit = 5000;
};

// Point d'arrêt d'exécution sur une instruction : liste des adresses que vise son opérande mémoire.
class AccessListDialog : public QDialog {
    Q_OBJECT
public:
    AccessListDialog(cm::Process& proc, const cm::Instruction& ins, QWidget* parent = nullptr);
    ~AccessListDialog() override;

signals:
    void addToTable(uint64_t address, cm::ValueType type);
    void showInHex(uint64_t address);
    void registersSeen(uint64_t ip, const cm::CpuRegisters& regs);

private:
    void refresh();
    cm::ValueType valueType() const;
    QString valueText(uint64_t address) const;
    cm::Process& proc_;
    cm::Instruction ins_;
    cm::Watcher watcher_;
    QLabel* status_;
    QTableWidget* table_;
    QPlainTextEdit* regs_;
    QPushButton* stop_;
    std::vector<cm::ProbedAddress> rows_;
};
