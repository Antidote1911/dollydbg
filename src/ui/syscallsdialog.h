// Arrêt sur appel système (Linux) : appels choisis, avec arrêt du programme ou simple ligne au journal.
#pragma once

#include "debugger.hpp"

#include <QDialog>

#include <vector>

class QComboBox;
class QTableWidget;

class SyscallsDialog : public QDialog {
public:
    explicit SyscallsDialog(const std::vector<cm::SyscallCatch>& catches, QWidget* parent = nullptr);
    std::vector<cm::SyscallCatch> catches() const;

private:
    void addRow(long nr, bool stop);
    QTableWidget* table_;
    QComboBox *name_, *action_;
};
