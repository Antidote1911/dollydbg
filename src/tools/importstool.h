// Imports et exports d'un module : ce qu'il prend aux bibliothèques, ce qu'il leur offre. Le rond de la première colonne pose
// ou retire un point d'arrêt ; double-clic : le code de la fonction.
#pragma once

#include <QWidget>

#include <cstdint>

class ImportsModel;
class QComboBox;
class QLabel;
class QLineEdit;
class QPoint;
class QSortFilterProxyModel;
class QTableView;
class QTabBar;
class Workspace;

class ImportsTool : public QWidget {
    Q_OBJECT
public:
    explicit ImportsTool(Workspace& ws, QWidget* parent = nullptr);

protected:
    void showEvent(QShowEvent* event) override;

private:
    void invalidate();
    void refreshModules();
    void reload();
    void updateCount();
    void toggle(int row); // ligne du modèle
    void showMenu(const QPoint& pos);

    Workspace& ws_;
    QComboBox* module_;
    QTabBar* kind_;
    QLineEdit* filter_;
    QLabel* count_;
    QTableView* view_;
    ImportsModel* model_;
    QSortFilterProxyModel* proxy_;
    bool dirty_ = true;
};
