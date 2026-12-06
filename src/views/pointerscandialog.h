#pragma once

#include "pointerscan.hpp"

#include <QAbstractTableModel>
#include <QDialog>
#include <QFutureWatcher>

namespace cm {
class Process;
}
class QLineEdit;
class QSpinBox;
class QProgressBar;
class QPushButton;
class QLabel;
class QTableView;

class PointerPathModel : public QAbstractTableModel {
    Q_OBJECT
public:
    explicit PointerPathModel(cm::Process& proc, QObject* parent = nullptr) : QAbstractTableModel(parent), proc_(proc) {}
    int rowCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : static_cast<int>(paths_.size()); }
    int columnCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : maxOffsets_ + 2; }
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation o, int role) const override;
    void setPaths(std::vector<cm::PointerPath> paths);
    const std::vector<cm::PointerPath>& paths() const { return paths_; }

private:
    cm::Process& proc_;
    std::vector<cm::PointerPath> paths_;
    int maxOffsets_ = 1;
};

class PointerScanDialog : public QDialog {
    Q_OBJECT
public:
    PointerScanDialog(cm::Process& proc, QWidget* parent = nullptr);
    void setTarget(uint64_t address);

signals:
    void addToTable(const QString& description, const QString& expression);

private:
    void startScan();
    void filterPaths();
    void savePaths();
    void loadPaths();
    cm::Process& proc_;
    cm::PointerScanner scanner_;
    QFutureWatcher<std::vector<cm::PointerPath>> watcher_;
    PointerPathModel* model_;
    QTableView* view_;
    QLineEdit* target_;
    QLineEdit* maxOffset_;
    QLineEdit* modules_;
    QSpinBox* maxLevel_;
    QSpinBox* maxResults_;
    QProgressBar* progress_;
    QPushButton* scanBtn_;
    QLabel* status_;
    std::string error_;
};
