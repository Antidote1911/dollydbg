// Graphe de la fonction : blocs de base disposés en couches (entrée en haut), reliés par les sauts.
// Vert : saut pris, rouge : non pris, orange : saut inconditionnel, bleu : cas d'un switch. Les boucles
// remontent par le côté. Double-clic sur une instruction : la montrer dans le CPU. Clic droit : la modifier,
// la remplacer par des NOP, poser un point d'arrêt… À l'arrêt, le bloc courant est encadré en vert et le graphe
// peut suivre l'instruction courante d'une fonction à l'autre.
#pragma once

#include <QWidget>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <vector>

class QGraphicsScene;
class QGraphicsView;
class QLabel;
class QLineEdit;
class QPoint;
class QToolButton;
class Workspace;

// État dessiné par les blocs, partagé avec eux.
struct GraphMarks {
    uint64_t ip = 0, selected = 0;
    std::map<uint64_t, bool> breakpoints;           // adresse → activé
    std::function<int(uint64_t, size_t)> patchKind; // 0 : intact, 1 : modifié à la main, 2 : par un script actif
};
struct GraphCallbacks {
    std::function<void(uint64_t)> select, open;
    std::function<void(uint64_t, const QPoint&)> menu;
};

class GraphTool : public QWidget {
public:
    explicit GraphTool(Workspace& ws, QWidget* parent = nullptr);

    void showFunction(uint64_t address);

protected:
    void changeEvent(QEvent* event) override;

private:
    void rebuild();
    void rebuildKeepingView();
    void fit();
    void updateMarks();
    void select(uint64_t address);
    void contextMenu(uint64_t address, const QPoint& screenPos);
    void editInstruction(uint64_t address);
    void writePatch(uint64_t address, const std::vector<uint8_t>& bytes);
    bool containsAddress(uint64_t address) const;

    Workspace& ws_;
    QGraphicsScene* scene_;
    QGraphicsView* view_ = nullptr;
    QLineEdit* address_;
    QLabel* info_;
    QToolButton* follow_;
    uint64_t entry_ = 0, focus_ = 0, lastIp_ = 0;
    std::shared_ptr<GraphMarks> marks_;
    GraphCallbacks actions_;
};

QWidget* createGraphTool(Workspace& ws);
