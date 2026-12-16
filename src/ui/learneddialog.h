// Noms appris : retenir les noms des fonctions d'un module, pour les retrouver dans un programme sans symboles.
#pragma once

#include "learnedfunctions.h"

#include <QDialog>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTreeWidget;
class Workspace;

class LearnedDialog : public QDialog {
    Q_OBJECT
public:
    LearnedDialog(Workspace& ws, uint64_t address, QWidget* parent = nullptr);

private:
    void learn();
    void forget();
    void fill();
    Workspace& ws_;
    uint64_t address_;
    QList<LearnedBase> bases_;
    QLineEdit* name_;
    QCheckBox* library_;
    QPushButton *learn_, *forget_;
    QLabel* result_;
    QTreeWidget* list_;
};
