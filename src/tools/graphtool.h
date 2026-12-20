// Graphe de la fonction : blocs de base disposés en couches (entrée en haut), reliés par les sauts.
// Vert : saut pris, rouge : non pris, orange : saut inconditionnel, bleu : cas d'un switch. Les boucles
// remontent par le côté. Double-clic sur une instruction : la montrer dans le CPU. Clic droit : la modifier,
// la remplacer par des NOP, poser un point d'arrêt… À l'arrêt, le bloc courant est encadré en vert et le graphe
// peut suivre l'instruction courante d'une fonction à l'autre. Un bloc se déplace en le tirant par son en-tête ;
// sa place est gardée dans la session, « Réorganiser » revient à la disposition calculée.
#pragma once

#include <QPointF>
#include <QWidget>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <vector>

class QGraphicsItem;
class QGraphicsScene;
class QGraphicsView;
class QLabel;
class QLineEdit;
class QPoint;
class QToolButton;
class Workspace;
namespace cm { struct LabPaths; }

// État dessiné par les blocs, partagé avec eux.
struct GraphMarks {
    std::shared_ptr<const cm::LabPaths> paths;
    uint64_t ip = 0, selected = 0;
    std::map<uint64_t, bool> breakpoints;           // adresse → activé
    std::function<bool(uint64_t)> visited;
    std::function<int(uint64_t, size_t)> patchKind; // 0 : intact, 1 : modifié à la main, 2 : par un script actif
};
struct GraphCallbacks {
    std::function<void(uint64_t)> select, open;
    std::function<void(uint64_t, const QPoint&)> menu;
    std::function<void(size_t, bool)> moved; // bloc n° déplacé ; vrai : bouton relâché
};

class GraphTool : public QWidget {
public:
    explicit GraphTool(Workspace& ws, QWidget* parent = nullptr);
    ~GraphTool() override;

    void showFunction(uint64_t address);

protected:
    void changeEvent(QEvent* event) override;
    void showEvent(QShowEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;

private:
    struct Edge;
    void clearScene();
    void followIp();
    void rebuild();
    void routeEdge(Edge& e);
    void blockMoved(size_t index, bool finished);
    void resetLayout();
    void rebuildKeepingView();
    void fit();
    void updateMarks();
    void updatePaths();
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
    QWidget* legend_;
    QLabel* partial_;
    QToolButton* follow_;
    QToolButton* reset_;
    std::vector<QGraphicsItem*> blocks_; // blocs du graphe affiché (BlockItem), dans l'ordre du graphe
    std::vector<uint64_t> blockStart_;
    std::vector<QPointF> autoPos_;       // place calculée de chaque bloc
    std::vector<Edge> edges_;
    uint64_t entry_ = 0, focus_ = 0, lastIp_ = 0;
    bool missed_ = false; // arrêt survenu pendant que le graphe était caché
    std::shared_ptr<GraphMarks> marks_;
    GraphCallbacks actions_;
};

QWidget* createGraphTool(Workspace& ws);
