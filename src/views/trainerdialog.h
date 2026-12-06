#pragma once

#include "cheattable.h"

#include <QColor>
#include <QDialog>

class QLineEdit;
class QPlainTextEdit;
class QTableWidget;
class QComboBox;
class QPushButton;

class TrainerDialog : public QDialog {
    Q_OBJECT
public:
    TrainerDialog(const std::vector<CheatEntry>& entries, const QString& processName, QWidget* parent = nullptr);

    static QString stubDirectory();

private:
    void generate();
    const std::vector<CheatEntry>& entries_;
    QLineEdit* title_;
    QLineEdit* process_;
    QPlainTextEdit* about_;
    QComboBox* platform_;
    QLineEdit* output_;
    QLineEdit* music_;
    QLineEdit* banner_;
    QLineEdit* icon_;
    QPushButton* accentBtn_;
    QColor accent_{0x35, 0xE0, 0xFF};
    void updateAccentButton();
    QTableWidget* table_;
};
