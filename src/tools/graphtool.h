// Graphe de la fonction : blocs de base disposés en couches (entrée en haut), reliés par les sauts.
// Vert : saut pris, rouge : non pris, orange : saut inconditionnel, bleu : cas d'un switch. Les boucles
// remontent par le côté. Double-clic sur une instruction : la montrer dans le CPU.
#pragma once

#include <QWidget>

#include <cstdint>

class QGraphicsScene;
class QGraphicsView;
class QLabel;
class QLineEdit;
class Workspace;

class GraphTool : public QWidget {
public:
    explicit GraphTool(Workspace& ws, QWidget* parent = nullptr);

    void showFunction(uint64_t address);

private:
    void rebuild();
    void fit();

    Workspace& ws_;
    QGraphicsScene* scene_;
    QGraphicsView* view_;
    QLineEdit* address_;
    QLabel* info_;
    uint64_t entry_ = 0, focus_ = 0;
};

QWidget* createGraphTool(Workspace& ws);
