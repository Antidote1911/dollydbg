// Outils de données : dissection de structures et liste des régions mémoire.
#pragma once

#include "types.hpp"

#include <QDialog>
#include <QMap>
#include <QString>

#include <cstdint>

namespace cm {
class Process;
}
class QLineEdit;
class QSpinBox;
class QTableWidget;
class QTreeWidget;
class QTreeWidgetItem;
class QTimer;

// Type d'un champ de structure (deviné ou choisi).
enum class FieldType { Pointer, Int64, Int32, Int16, Byte, Float, Double, String, Hex32, Hex64 };

// « Dissection de structures » : la mémoire autour d'une adresse lue comme une suite de champs typés
// (pointeurs, entiers, flottants, textes devinés), les pointeurs se dépliant sur la structure pointée. Chaque
// champ connaît son expression ([[base]+18]+4) : on l'ajoute à la table telle quelle.
class StructureDialog : public QDialog {
    Q_OBJECT
public:
    StructureDialog(cm::Process& proc, const QString& expression, QWidget* parent = nullptr);
    void setExpression(const QString& expression);

signals:
    void addToTable(const QString& description, const QString& expression, cm::ValueType type, int length);
    void showInHex(uint64_t address);
    void showInDisassembler(uint64_t address);

private:
    void rebuild();
    void populate(QTreeWidgetItem* parent, uint64_t base, const QString& baseExpr, int depth);
    void refreshValues();
    void refreshItem(QTreeWidgetItem* it);
    void contextMenu(const QPoint& pos);
    void editValue(QTreeWidgetItem* it);
    QString overrideKey(QTreeWidgetItem* it) const;

    cm::Process& proc_;
    QLineEdit* address_;
    QSpinBox* size_;
    QTreeWidget* tree_;
    QTimer* timer_;
    QMap<QString, int> overrides_; // expression du champ -> FieldType choisi
};

// Toutes les régions mémoire du processus, avec protections et fichier mappé.
class RegionsDialog : public QDialog {
    Q_OBJECT
public:
    RegionsDialog(cm::Process& proc, QWidget* parent = nullptr);

signals:
    void showInHex(uint64_t address);
    void showInDisassembler(uint64_t address);
    void dissect(uint64_t address);

private:
    void refresh();
    void applyFilter();
    cm::Process& proc_;
    QLineEdit* filter_;
    QTableWidget* table_;
};
