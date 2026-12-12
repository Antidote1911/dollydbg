#pragma once

#include "cheattable.h"

#include <QDialog>

class QLineEdit;
class QTableWidget;
class StubForm;

class TrainerDialog : public QDialog {
    Q_OBJECT
public:
    TrainerDialog(const std::vector<CheatEntry>& entries, const QString& processName, QWidget* parent = nullptr);

private:
    void generate();
    const std::vector<CheatEntry>& entries_;
    QLineEdit* process_;
    StubForm* form_;
    QTableWidget* table_;
};
