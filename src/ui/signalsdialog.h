// Réglage des signaux (Linux) et exceptions (Windows) : s'arrêter dessus, les transmettre au programme.
#pragma once

#include <QDialog>

class QTableWidget;
class QCheckBox;

class SignalsDialog : public QDialog {
public:
    explicit SignalsDialog(QWidget* parent = nullptr);

private:
    void save();
    QTableWidget* table_;
    QCheckBox *otherStop_, *otherPass_;
};
