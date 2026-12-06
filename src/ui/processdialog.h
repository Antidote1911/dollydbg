#pragma once

#include <QDialog>

class QCheckBox;
class QLineEdit;
class QTreeWidget;

class ProcessDialog : public QDialog {
    Q_OBJECT
public:
    explicit ProcessDialog(QWidget* parent = nullptr);
    uint32_t selectedPid() const { return pid_; }
    bool attachDebugger() const;

private:
    void refresh();
    void applyFilter();
    QLineEdit* filter_;
    QTreeWidget* tree_;
    QCheckBox* debug_;
    uint32_t pid_ = 0;
};
