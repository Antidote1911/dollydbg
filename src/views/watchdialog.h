#pragma once

#include "disasm.hpp"
#include "watcher.hpp"

#include <QDialog>

#include <map>
#include <optional>

namespace cm {
class Process;
}
class QTableWidget;
class QPlainTextEdit;
class QLabel;
class QPushButton;

class WatchDialog : public QDialog {
    Q_OBJECT
public:
    WatchDialog(cm::Process& proc, uint64_t address, int size, cm::WatchKind kind, QWidget* parent = nullptr);
    ~WatchDialog() override;

signals:
    void showDisassembly(uint64_t address);
    void addScript(const QString& description, const QString& script);
    // Registres au dernier passage sur une instruction exécutée (surveillance d'exécution).
    void registersSeen(uint64_t ip, const cm::CpuRegisters& regs);

private:
    void refresh();
    uint64_t instructionAddress(const cm::WatchHit& h);
    void createScript();
    cm::Process& proc_;
    cm::Watcher watcher_;
    cm::WatchKind kind_;
    QTableWidget* table_;
    QPlainTextEdit* regs_;
    QLabel* status_;
    QPushButton* stopBtn_;
    std::vector<cm::WatchHit> hits_;
    std::map<uint64_t, std::optional<cm::Instruction>> cache_;
};
