// Vue hexadécimale (reprise de CheatMagic, licence MIT).
#pragma once

#include "disasm.hpp"
#include "types.hpp"
#include "watcher.hpp"

#include <QAbstractScrollArea>

#include <map>
#include <optional>
#include <vector>

namespace cm {
class DebugSession;
class Process;
class SymbolTable;
} // namespace cm
class CheatTableModel;

class HexView : public QAbstractScrollArea {
    Q_OBJECT
public:
    explicit HexView(cm::Process& proc, QWidget* parent = nullptr);
    void setAddress(uint64_t address, bool select = true);
    uint64_t topAddress() const { return top_; }
    uint64_t selection() const { return sel_; }

signals:
    void addToTable(uint64_t address, cm::ValueType type);
    void watch(uint64_t address, int size, cm::WatchKind kind);
    void selectionChanged(uint64_t address);
    void dataBreakpoint(uint64_t address, cm::WatchKind kind);
    void dissect(uint64_t address);
    void showCode(uint64_t address);

protected:
    void paintEvent(QPaintEvent*) override;
    void keyPressEvent(QKeyEvent*) override;
    void mousePressEvent(QMouseEvent*) override;
    void wheelEvent(QWheelEvent*) override;
    void contextMenuEvent(QContextMenuEvent*) override;

private:
    int visibleRows() const;
    void scrollRows(int64_t rows);
    void ensureVisible();
    cm::Process& proc_;
    uint64_t top_ = 0, sel_ = 0;
    bool lowNibble_ = false;
    std::map<uint64_t, uint8_t> last_;
    std::map<uint64_t, qint64> changedAt_;
    int charW_ = 8, lineH_ = 16;
};
