#pragma once

#include <QDialog>
#include <QPointer>

class HexDocument;
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class StubForm;

// Générateur de patcher autonome à partir de deux fichiers comparés dans l'éditeur hexadécimal.
class PatcherDialog : public QDialog {
    Q_OBJECT
public:
    PatcherDialog(HexDocument* a, HexDocument* b, QWidget* parent = nullptr);

private:
    void directionChanged();
    void generate();
    HexDocument* original() const;
    HexDocument* patched() const;
    QPointer<HexDocument> a_, b_;
    QComboBox* direction_;
    QLabel* unsaved_;
    QLineEdit* target_;
    QCheckBox* backup_;
    StubForm* form_;
};
