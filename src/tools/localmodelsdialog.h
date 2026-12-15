// Fenêtre « Modèles gratuits » de l'assistant : installer, utiliser ou supprimer un modèle local, choisir le moteur.
// Elle peut être fermée pendant un téléchargement, qui continue.
#pragma once

#include <QDialog>
#include <QList>

class QComboBox;
class QLabel;
class QProgressBar;
class QPushButton;

class LocalModelsDialog : public QDialog {
    Q_OBJECT
public:
    explicit LocalModelsDialog(QWidget* parent = nullptr);

signals:
    void modelChosen(const QString& id); // à utiliser maintenant par l'assistant

private:
    void refresh();
    void install(const QString& id);
    void remove(const QString& id);
    void showProgress(const QString& what, qint64 done, qint64 total);

    struct Row {
        QString id;
        QLabel* advice;
        QPushButton *main, *remove;
    };
    QList<Row> rows_;
    QLabel *machine_, *folder_, *state_, *engineNote_;
    QComboBox* engine_;
    QPushButton *cancel_, *changeFolder_;
    QProgressBar* progress_;
};
