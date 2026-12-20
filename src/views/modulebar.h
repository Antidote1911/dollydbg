// Vue d'ensemble du module montré dans le CPU.
#pragma once

#include "process.hpp"

#include <QWidget>
#include <map>
#include <optional>

class Workspace;
class DisasmView;

class ModuleBar final : public QWidget {
public:
    ModuleBar(Workspace& ws, DisasmView& view);
    int position(uint64_t address) const;
    uint64_t addressAt(int x) const;
    QString description(int x) const;

protected:
    void paintEvent(QPaintEvent*) override;
    void keyPressEvent(QKeyEvent*) override;
    void focusInEvent(QFocusEvent*) override;
    void focusOutEvent(QFocusEvent*) override;
    void mousePressEvent(QMouseEvent*) override;
    void mouseMoveEvent(QMouseEvent*) override;
    void mouseReleaseEvent(QMouseEvent*) override;
    bool event(QEvent*) override;

private:
    void activate(uint64_t address);
    void preview(uint64_t address);
    QString descriptionAt(uint64_t address) const;
    void refresh();
    void refreshMarks();
    bool contains(uint64_t address) const;
    const cm::MemoryRegion* regionAt(uint64_t address) const;

    Workspace& ws_;
    DisasmView& view_;
    cm::ModuleInfo module_;
    std::vector<cm::MemoryRegion> regions_;
    std::map<uint64_t, bool> breaks_;
    std::map<uint64_t, QString> bookmarks_;
    uint64_t ip_ = 0;
    int drag_ = -1;
    std::optional<uint64_t> preview_;
};
