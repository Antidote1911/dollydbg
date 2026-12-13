#pragma once

#include <QByteArray>
#include <QDialog>
#include <QList>
#include <QString>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QTreeWidget;
class StubForm;
class Workspace;

// Exécutable autonome tiré des patchs de l'onglet Patchs : un patcher, qui modifie le fichier du module sur le
// disque, ou un loader, qui lance le programme et écrit les patchs dans sa mémoire.
class PatchExportDialog : public QDialog {
    Q_OBJECT
public:
    explicit PatchExportDialog(Workspace& ws, QWidget* parent = nullptr);

    struct Patch {
        QString module, path; // nom du module ; fichier, s'il est connu
        quint64 offset = 0;   // depuis la base du module
        QByteArray before, after;
    };

private:
    void modeChanged();
    void moduleChanged();
    void generate();
    bool generatePatcher(const QList<Patch>& patches);
    bool generateLoader(const QList<Patch>& patches);
    bool loader() const;
    QList<Patch> checked() const;

    Workspace& ws_;
    QList<Patch> patches_;
    QString program_; // programme principal (nom du fichier)
    QComboBox* mode_;
    QLabel* modeHint_;
    QTreeWidget* list_;
    QWidget* patcherBox_;
    QComboBox* module_;
    QLineEdit* moduleFile_;
    QCheckBox* backup_;
    QWidget* loaderBox_;
    QLineEdit* arguments_;
    QLineEdit* target_;
    StubForm* form_;
};
