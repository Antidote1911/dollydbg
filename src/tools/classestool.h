// Classes du module analysé : C++ (informations de type du compilateur) et Delphi. Sous chaque classe, ses méthodes virtuelles.
// Double-clic sur une méthode : son code. Clic droit sur une classe : ses objets en mémoire, le code qui la crée.
#pragma once

#include <QHash>
#include <QWidget>

#include <cstdint>

class QComboBox;
class QLabel;
class QLineEdit;
class QPoint;
class QToolButton;
class QTreeWidget;
class QTreeWidgetItem;
class Workspace;

class ClassesTool : public QWidget {
    Q_OBJECT
public:
    explicit ClassesTool(Workspace& ws, QWidget* parent = nullptr);

private:
    void refreshModules();
    void rebuild();
    void applyFilter();
    void addMethods(QTreeWidgetItem* item); // à l'ouverture de la classe
    void activate(QTreeWidgetItem* item);
    void showMenu(const QPoint& pos);
    void select(const QString& name);
    void showItem(QTreeWidgetItem* item);
    void findDelphiObject();
    void showHierarchy(QTreeWidgetItem* item);

    Workspace& ws_;
    QComboBox* module_;
    QLineEdit* filter_;
    QWidget* lookupBar_;
    QLineEdit* object_;
    QLabel* hierarchy_;
    QToolButton* library_; // visible quand le module contient des classes de bibliothèque
    QLabel* count_;
    QTreeWidget* tree_;
    QHash<QString, QTreeWidgetItem*> byName_;
    QHash<qulonglong, QTreeWidgetItem*> byVmt_;
};
