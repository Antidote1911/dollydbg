// Expressions surveillées : leur valeur, relue à chaque arrêt et, pendant l'exécution, deux fois par seconde.
#pragma once

#include <QHash>
#include <QTimer>
#include <QWidget>

class QComboBox;
class QLineEdit;
class QPoint;
class QTableWidget;
class Workspace;

class WatchesTool : public QWidget {
    Q_OBJECT
public:
    explicit WatchesTool(Workspace& ws, QWidget* parent = nullptr);

protected:
    void showEvent(QShowEvent* event) override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void rebuild();
    void refresh();
    void remove();
    void showMenu(const QPoint& pos);

    Workspace& ws_;
    QLineEdit* input_;
    QComboBox* type_;
    QTableWidget* table_;
    QTimer live_;
    QHash<QString, QString> before_, atStop_; // valeurs de l'arrêt précédent et de celui-ci
    bool filling_ = false;
};
