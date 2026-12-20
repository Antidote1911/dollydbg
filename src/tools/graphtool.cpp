#include "graphtool.h"

#include "analysis.hpp"
#include "cheattable.h"
#include "debugger.hpp"
#include "patchdialog.h"
#include "expression.hpp"
#include "lab.hpp"
#include "process.hpp"
#include "symbols.hpp"
#include "theme.h"
#include "workspace.h"

#include <QGraphicsItem>
#include <QGraphicsScene>
#include <QGraphicsSceneContextMenuEvent>
#include <QGraphicsSceneMouseEvent>
#include <QGraphicsView>
#include <QHBoxLayout>
#include <QLabel>
#include <QKeyEvent>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPainterPath>
#include <QScrollBar>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <algorithm>
#include <map>
#include <set>
#include <utility>

using namespace cm;

namespace {

constexpr qreal PadX = 8, PadY = 6, Gutter = 12, LayerGap = 56, NodeGap = 36;
constexpr int MaxLineChars = 64;

QColor pathColor(int mask)
{
    return mask == 1 ? theme::code::Call : mask == 2 ? theme::Accent : theme::Good;
}

QColor edgeColor(EdgeKind k)
{
    switch (k) {
    case EdgeKind::Taken: return theme::Good;
    case EdgeKind::NotTaken: return theme::Bad;
    case EdgeKind::Case: return theme::code::Call;
    case EdgeKind::Jump:
    case EdgeKind::Fallthrough: return theme::Accent;
    }
    return theme::surfaces().TextDim;
}

// Une ligne d'instruction : adresse (décalage dans la fonction), mnémonique, opérandes.
struct Line {
    uint64_t address = 0;
    size_t size = 1;
    QString offset, mnemonic, operands;
    QColor color;
};

class BlockItem : public QGraphicsItem {
public:
    BlockItem(size_t index, QString title, std::vector<Line> lines, const QFont& font, bool entry, bool exits,
              std::shared_ptr<const GraphMarks> marks, const GraphCallbacks* actions)
        : index_(index), title_(std::move(title)), lines_(std::move(lines)), font_(font), entry_(entry), exits_(exits),
          marks_(std::move(marks)), actions_(actions)
    {
        const QFontMetricsF fm(font_);
        lineH_ = fm.height();
        charW_ = fm.horizontalAdvance(QLatin1Char('M'));
        for (const Line& l : lines_) mnemonicChars_ = std::max<int>(mnemonicChars_, int(l.mnemonic.size()) + 1);
        int chars = int(title_.size());
        for (const Line& l : lines_)
            chars = std::max<int>(chars, int(l.offset.size() + 1 + mnemonicChars_ + l.operands.size()));
        size_ = QSizeF(std::min(chars, MaxLineChars + 14) * charW_ + 2 * PadX + Gutter, (lines_.size() + 1) * lineH_ + 2 * PadY + 4);
        setFlag(ItemIsSelectable);
        setAcceptHoverEvents(true);
    }
    QRectF boundingRect() const override { return QRectF(QPointF(0, 0), size_).adjusted(-2, -2, 2, 2); }
    QSizeF size() const { return size_; }
    bool contains(uint64_t a) const
    {
        return !lines_.empty() && a >= lines_.front().address && a <= lines_.back().address;
    }
    qreal lineY(uint64_t a) const
    {
        for (size_t i = 0; i < lines_.size(); ++i)
            if (lines_[i].address == a) return PadY + 4 + (i + 1) * lineH_;
        return 0;
    }

    void paint(QPainter* p, const QStyleOptionGraphicsItem*, QWidget*) override
    {
        const QRectF r(QPointF(0, 0), size_);
        p->setRenderHint(QPainter::Antialiasing);
        const bool current = marks_->ip && contains(marks_->ip); // bloc où le programme est arrêté
        QColor border = entry_ ? theme::Accent.darker(140) : theme::surfaces().BorderSoft;
        if (isSelected()) border = theme::Accent;
        if (current) border = theme::Good;
        p->setPen(QPen(border, current || isSelected() ? 2 : 1));
        p->setBrush(theme::surfaces().Panel);
        p->drawRoundedRect(r, 4, 4);
        // En-tête : nom du bloc.
        QRectF head(r.left(), r.top(), r.width(), lineH_ + PadY);
        p->setPen(Qt::NoPen);
        p->setBrush(theme::surfaces().Header);
        p->drawRoundedRect(head, 4, 4);
        p->drawRect(head.adjusted(0, head.height() / 2, 0, 0));
        p->setFont(font_);
        p->setPen(current ? theme::Good : entry_ ? theme::Accent : theme::surfaces().TextDim);
        p->drawText(QRectF(PadX, PadY / 2, r.width() - 2 * PadX, lineH_), Qt::AlignLeft | Qt::AlignVCenter, title_);
        qreal y = PadY + 4 + lineH_;
        for (const Line& l : lines_) {
            int path = 0;
            if (marks_->paths) {
                const auto& trace = marks_->paths->instructions;
                if (auto it = trace.find(l.address); it != trace.end()) path = it->second;
            }
            // Code modifié : à la main (rouge) ou par un script actif de la table (orange), comme dans le CPU.
            const int patch = marks_->patchKind ? marks_->patchKind(l.address, l.size) : 0;
            const QColor patchColor = patch == 1 ? theme::code::Changed : theme::code::Patch;
            if (l.address == marks_->selected) p->fillRect(QRectF(1, y, r.width() - 2, lineH_), theme::code::Selection);
            else if (l.address == marks_->ip) {
                QColor c = theme::code::Jump;
                c.setAlpha(80);
                p->fillRect(QRectF(1, y, r.width() - 2, lineH_), c);
            } else if (patch) {
                QColor c = patchColor;
                c.setAlpha(40);
                p->fillRect(QRectF(1, y, r.width() - 2, lineH_), c);
            } else if (l.address == hover_) p->fillRect(QRectF(1, y, r.width() - 2, lineH_), theme::surfaces().PanelAlt);
            else if (path) {
                QColor c = pathColor(path);
                c.setAlpha(path == 3 ? 26 : 48);
                p->fillRect(QRectF(1, y, r.width() - 2, lineH_), c);
            }
            if (marks_->visited(l.address)) {
                if (!path && !patch && l.address != marks_->ip && l.address != marks_->selected && l.address != hover_)
                    p->fillRect(QRectF(1, y, r.width() - 2, lineH_), theme::code::VisitedBackground);
                p->fillRect(QRectF(r.right() - 9, y + 1, 3, lineH_ - 2), theme::code::Visited);
            }
            if (path) p->fillRect(QRectF(r.right() - 5, y, 4, lineH_), pathColor(path));
            if (patch) p->fillRect(QRectF(1, y, 3, lineH_), patchColor);
            // Point d'arrêt (pastille) et instruction courante (triangle).
            const QPointF mark(PadX + Gutter / 2 - 2, y + lineH_ / 2);
            const qreal rad = std::max<qreal>(3, lineH_ / 3);
            if (auto bp = marks_->breakpoints.find(l.address); bp != marks_->breakpoints.end()) {
                p->setPen(Qt::NoPen);
                p->setBrush(bp->second ? theme::code::Changed : theme::surfaces().TextDim);
                p->drawEllipse(mark, rad, rad);
            }
            if (l.address == marks_->ip) {
                p->setPen(Qt::NoPen);
                p->setBrush(theme::code::Jump);
                p->drawPolygon(QPolygonF{{mark.x() - rad, mark.y() - rad}, {mark.x() + rad, mark.y()}, {mark.x() - rad, mark.y() + rad}});
            }
            qreal x = PadX + Gutter;
            p->setPen(patch ? patchColor : theme::Good);
            p->drawText(QPointF(x, y + lineH_ * 0.78), l.offset);
            x += (l.offset.size() + 1) * charW_;
            p->setPen(l.color);
            p->drawText(QPointF(x, y + lineH_ * 0.78), l.mnemonic);
            x += mnemonicChars_ * charW_;
            p->setPen(theme::surfaces().Text);
            QString ops = l.operands;
            if (ops.size() > MaxLineChars) ops = ops.left(MaxLineChars - 1) + QChar(0x2026);
            p->drawText(QPointF(x, y + lineH_ * 0.78), ops);
            y += lineH_;
        }
        if (exits_) {
            p->setPen(QPen(theme::Bad, 2));
            p->drawLine(QPointF(r.left() + 6, r.bottom()), QPointF(r.right() - 6, r.bottom()));
        }
    }

protected:
    uint64_t addressAt(QPointF pos) const
    {
        const int i = int((pos.y() - PadY - 4) / lineH_) - 1;
        return i >= 0 && i < int(lines_.size()) ? lines_[size_t(i)].address : 0;
    }
    // En-tête (nom du bloc) : la poignée pour déplacer le bloc.
    bool onHeader(QPointF pos) const { return pos.y() < lineH_ + PadY; }
    void hoverMoveEvent(QGraphicsSceneHoverEvent* e) override
    {
        if (!dragging_) {
            if (onHeader(e->pos())) setCursor(Qt::SizeAllCursor);
            else unsetCursor();
        }
        const uint64_t a = addressAt(e->pos());
        if (a != hover_) {
            hover_ = a;
            update();
        }
    }
    void hoverLeaveEvent(QGraphicsSceneHoverEvent*) override
    {
        if (!dragging_) unsetCursor();
        hover_ = 0;
        update();
    }
    void mousePressEvent(QGraphicsSceneMouseEvent* e) override
    {
        if (e->button() == Qt::LeftButton && onHeader(e->pos()) && actions_->moved) {
            dragging_ = true;
            grab_ = e->pos();
            start_ = pos();
            setCursor(Qt::ClosedHandCursor);
            setZValue(2); // au-dessus des autres blocs pendant le déplacement
            e->accept();
            return;
        }
        if (const uint64_t a = addressAt(e->pos()); a && e->button() == Qt::LeftButton) actions_->select(a);
        QGraphicsItem::mousePressEvent(e);
    }
    void mouseMoveEvent(QGraphicsSceneMouseEvent* e) override
    {
        if (!dragging_) return QGraphicsItem::mouseMoveEvent(e);
        setPos(e->scenePos() - grab_);
        actions_->moved(index_, false);
    }
    void mouseReleaseEvent(QGraphicsSceneMouseEvent* e) override
    {
        if (!dragging_) return QGraphicsItem::mouseReleaseEvent(e);
        dragging_ = false;
        setZValue(1);
        setCursor(Qt::SizeAllCursor);
        if (pos() != start_) actions_->moved(index_, true);
    }
    void mouseDoubleClickEvent(QGraphicsSceneMouseEvent* e) override
    {
        if (const uint64_t a = addressAt(e->pos())) {
            actions_->select(a);
            actions_->open(a);
        }
    }
    void contextMenuEvent(QGraphicsSceneContextMenuEvent* e) override
    {
        if (const uint64_t a = addressAt(e->pos())) {
            actions_->select(a);
            actions_->menu(a, e->screenPos());
            e->accept();
        }
    }

private:
    size_t index_;
    QString title_;
    std::vector<Line> lines_;
    QFont font_;
    bool entry_, exits_;
    std::shared_ptr<const GraphMarks> marks_;
    const GraphCallbacks* actions_;
    QSizeF size_;
    qreal lineH_ = 14, charW_ = 7;
    int mnemonicChars_ = 7;
    uint64_t hover_ = 0;
    bool dragging_ = false;
    QPointF grab_, start_;
};

// Vue : molette = défilement, Ctrl+molette = zoom, glisser = déplacer.
class GraphView : public QGraphicsView {
public:
    using QGraphicsView::QGraphicsView;
    std::function<bool(QKeyEvent*)> keys; // vrai si la touche est traitée
    std::function<QString()> emptyText;   // aucun graphe : pourquoi, et comment en afficher un

protected:
    void paintEvent(QPaintEvent* e) override
    {
        QGraphicsView::paintEvent(e);
        if (!scene() || !scene()->items().isEmpty() || !emptyText) return;
        QPainter p(viewport());
        p.setPen(theme::surfaces().TextDim);
        p.drawText(viewport()->rect().adjusted(24, 24, -24, -24), Qt::AlignCenter | Qt::TextWordWrap, emptyText());
    }
    void keyPressEvent(QKeyEvent* e) override
    {
        if (keys && keys(e)) return;
        QGraphicsView::keyPressEvent(e);
    }
    void wheelEvent(QWheelEvent* e) override
    {
        if (e->modifiers() & Qt::ControlModifier) {
            const qreal f = e->angleDelta().y() > 0 ? 1.15 : 1 / 1.15;
            const qreal s = transform().m11() * f;
            if (s > 0.05 && s < 4) scale(f, f);
            return;
        }
        QGraphicsView::wheelEvent(e);
    }
};

} // namespace

// Flèche entre deux blocs, retracée quand l'un d'eux est déplacé.
struct GraphTool::Edge {
    size_t from = 0, to = 0;
    uint64_t origin = 0;
    EdgeKind kind = EdgeKind::Jump;
    size_t outIndex = 0, outCount = 1; // point de sortie sous le bloc source
    bool back = false;                  // boucle : remonte par la gauche
    int lane = 0;                       // couloir à gauche des blocs (boucles, flèches qui remontent)
    QPainterPath autoPath;              // tracé entre les places calculées (par les nœuds virtuels)
    QGraphicsPathItem* line = nullptr;
    QGraphicsPolygonItem* head = nullptr;
};

GraphTool::~GraphTool() = default;

GraphTool::GraphTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws), marks_(std::make_shared<GraphMarks>())
{
    marks_->visited = [this](uint64_t a) { return ws_.visitedCode().contains(a); };
    marks_->patchKind = [this](uint64_t a, size_t size) {
        if (overlapsCodePatch(*ws_.patches(), a, size)) return 1;
        const uint64_t end = a + std::max<size_t>(size, 1);
        if (auto* table = ws_.table())
            for (const auto& e : table->entries()) {
                if (e.kind != CheatEntry::Script || !e.state || !e.state->enabled) continue;
                for (auto& [at, orig] : e.state->backup)
                    if (at < end && at + orig.size() > a) return 2;
            }
        return 0;
    };
    actions_.select = [this](uint64_t a) { select(a); };
    actions_.open = [this](uint64_t a) {
        ws_.setCodeCursor(a);
        emit ws_.codeRequested(a);
    };
    actions_.menu = [this](uint64_t a, const QPoint& pos) { contextMenu(a, pos); };
    actions_.moved = [this](size_t index, bool finished) { blockMoved(index, finished); };

    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(4, 4, 4, 4);
    auto* bar = new QHBoxLayout;
    address_ = new QLineEdit;
    address_->setPlaceholderText(tr("Fonction : adresse, symbole, module+décalage… (G dans le CPU)"));
    auto* fromCpu = theme::iconButton("cpu", tr("Fonction de l'instruction sélectionnée dans le CPU"));
    auto* fitBtn = new QToolButton;
    fitBtn->setText(tr("Ajuster"));
    fitBtn->setToolTip(tr("Afficher tout le graphe (Ctrl+molette : zoom)"));
    auto* zoom1 = new QToolButton;
    zoom1->setText(QStringLiteral("100 %"));
    reset_ = new QToolButton;
    reset_->setText(tr("Réorganiser"));
    reset_->setToolTip(tr("Remettre les blocs déplacés à leur place calculée (un bloc se déplace en le tirant par son en-tête)"));
    reset_->setEnabled(false);
    follow_ = new QToolButton;
    follow_->setText(tr("Suivre rip"));
    follow_->setCheckable(true);
    follow_->setChecked(true);
    follow_->setToolTip(tr("À chaque arrêt, afficher la fonction de l'instruction courante"));
    info_ = new QLabel;
    info_->setObjectName("Dim");
    address_->setMinimumWidth(140);
    bar->addWidget(address_, 1);
    bar->addWidget(fromCpu);
    bar->addWidget(fitBtn);
    bar->addWidget(zoom1);
    bar->addWidget(reset_);
    bar->addWidget(follow_);
    bar->addWidget(info_);
    lay->addLayout(bar);
    legend_ = new QWidget;
    legend_->setObjectName("LabPathLegend");
    auto* legend = new QHBoxLayout(legend_);
    legend->setContentsMargins(0, 0, 0, 0);
    legend->addWidget(new QLabel(tr("Labo")));
    const QStringList labels{tr("Appel A"), tr("Appel B"), tr("A et B")};
    for (int i = 0; i < labels.size(); ++i) {
        auto* label = new QLabel(QStringLiteral("  ■  ") + labels[i]);
        label->setStyleSheet(QStringLiteral("color: %1; font-weight: 600").arg(pathColor(i + 1).name()));
        legend->addWidget(label);
    }
    partial_ = new QLabel(tr("Trace partielle"));
    legend->addWidget(partial_);
    legend->addStretch();
    auto* back = new QToolButton;
    back->setObjectName("LabGraphBack");
    back->setText(tr("Retour au Labo"));
    back->setIcon(theme::icon("lab"));
    back->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    connect(back, &QToolButton::clicked, this, [this] {
        if (marks_->paths) emit ws_.labRequested(marks_->paths->function);
    });
    legend->addWidget(back);
    legend_->hide();
    lay->addWidget(legend_);
    scene_ = new QGraphicsScene(this);
    connect(&ws_, &Workspace::labPathsChanged, this, &GraphTool::updatePaths);
    auto* gv = new GraphView(scene_);
    gv->keys = [this](QKeyEvent* e) {
        const uint64_t a = marks_->selected;
        if (!a || !containsAddress(a)) return false;
        switch (e->key()) {
        case Qt::Key_F2: editInstruction(a); return true;
        case Qt::Key_F5: ws_.toggleBreakpoint(a); return true;
        case Qt::Key_F4:
            if (!ws_.stopped()) return false;
            ws_.debugger()->runTo(a);
            emit ws_.debugStateChanged();
            return true;
        case Qt::Key_Return:
        case Qt::Key_Enter: actions_.open(a); return true;
        default: return false;
        }
    };
    gv->emptyText = [this] {
        if (!ws_.isOpen()) return tr("Aucun processus ouvert");
        if (entry_) return info_->text(); // graphe impossible : la raison
        return tr("Aucune fonction affichée.\nChoisissez-en une dans la liste des fonctions puis appuyez sur G dans le CPU, ou tapez son nom ci-dessus.");
    };
    gv->setResizeAnchor(QGraphicsView::AnchorViewCenter);
    view_ = gv;
    view_->setFocusPolicy(Qt::StrongFocus);
    view_->setBackgroundBrush(theme::surfaces().Window);
    view_->setDragMode(QGraphicsView::ScrollHandDrag);
    view_->setRenderHints(QPainter::Antialiasing | QPainter::TextAntialiasing);
    view_->setViewportUpdateMode(QGraphicsView::SmartViewportUpdate);
    lay->addWidget(view_, 1);

    connect(address_, &QLineEdit::returnPressed, this, [this] {
        std::string err;
        if (!ws_.isOpen()) return;
        if (auto a = evaluateAddress(&ws_.process(), address_->text().trimmed().toStdString(), &err)) showFunction(*a);
        else info_->setText(QString::fromStdString(err));
    });
    connect(fromCpu, &QToolButton::clicked, this, [this] {
        if (ws_.codeCursor()) showFunction(ws_.codeCursor());
    });
    connect(fitBtn, &QToolButton::clicked, this, &GraphTool::fit);
    connect(zoom1, &QToolButton::clicked, this, [this] { view_->setTransform(QTransform()); });
    connect(reset_, &QToolButton::clicked, this, &GraphTool::resetLayout);
    connect(&ws_, &Workspace::graphRequested, this, &GraphTool::showFunction);
    connect(&ws_, &Workspace::processChanged, this, [this] {
        clearScene();
        entry_ = 0;
        lastIp_ = 0;
        missed_ = false;
        info_->clear();
    });
    connect(&ws_, &Workspace::debugStateChanged, this, [this] {
        updateMarks();
        const uint64_t ip = marks_->ip;
        if (!ip || ip == lastIp_) return;
        lastIp_ = ip;
        missed_ = !isVisible();
        if (!missed_) followIp();
    });
    connect(follow_, &QToolButton::toggled, this, [this](bool on) {
        if (on) followIp();
    });
    connect(&ws_, &Workspace::visitedCodeChanged, this, [this] { scene_->update(); });
    connect(&ws_, &Workspace::breakpointsChanged, this, &GraphTool::updateMarks);
    connect(&ws_, &Workspace::patchesChanged, this, [this] {
        if (entry_) rebuildKeepingView(); // le code a changé : les blocs peuvent changer aussi
    });
    if (auto* table = ws_.table())
        connect(table, &QAbstractItemModel::dataChanged, this, [this] { scene_->update(); }); // script activé ou non
    connect(&ws_, &Workspace::analysisFinished, this, [this] {
        if (entry_) rebuild(); // tailles des fonctions et tables de sauts maintenant connues
    });
}

void GraphTool::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event->type() == QEvent::FontChange && entry_) rebuildKeepingView();
    if (event->type() == QEvent::PaletteChange && view_)
        view_->setBackgroundBrush(theme::surfaces().Window);
}

void GraphTool::followIp()
{
    const uint64_t ip = marks_->ip;
    if (!ip || !follow_->isChecked()) return;
    if (!containsAddress(ip)) {
        showFunction(ip);
        return;
    }
    for (QGraphicsItem* it : scene_->items())
        if (auto* b = dynamic_cast<BlockItem*>(it); b && b->contains(ip))
            view_->ensureVisible(b->mapRectToScene(QRectF(0, b->lineY(ip), b->size().width(), 20)), 40, 60);
}

void GraphTool::resizeEvent(QResizeEvent* event)
{
    QWidget::resizeEvent(event);
    info_->setVisible(width() >= 640); // étroit : le nom de la fonction et les boutons d'abord
}

void GraphTool::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    // Programme arrêté ailleurs pendant que la page était cachée. Une fonction demandée entre-temps (G) garde la main.
    if (missed_)
        QTimer::singleShot(0, this, [this] {
            if (!std::exchange(missed_, false)) return;
            updateMarks();
            followIp();
        });
}

void GraphTool::showFunction(uint64_t address)
{
    if (!ws_.isOpen() || !address) return;
    missed_ = false;
    focus_ = address;
    marks_->selected = address;
    updateMarks();
    uint64_t entry = address;
    if (auto an = ws_.analysis(address)) {
        if (const AnalyzedFunction* f = an->functionAt(address)) entry = f->start;
    } else if (auto* sym = ws_.symbols()) {
        if (auto hit = sym->lookup(address)) entry = hit->start;
    }
    const bool same = entry == entry_;
    entry_ = entry;
    rebuild();
    // Centrer sur l'instruction demandée.
    for (QGraphicsItem* it : scene_->items()) {
        auto* b = dynamic_cast<BlockItem*>(it);
        if (b && b->contains(address)) {
            view_->centerOn(b->mapToScene(QPointF(b->size().width() / 2, b->lineY(address))));
            break;
        }
    }
    (void)same;
}

void GraphTool::clearScene()
{
    marks_->paths.reset();
    legend_->hide();
    scene_->clear();
    blocks_.clear();
    blockStart_.clear();
    autoPos_.clear();
    edges_.clear();
    reset_->setEnabled(false);
}

void GraphTool::rebuild()
{
    clearScene();
    if (!ws_.isOpen() || !entry_) return;
    Process& proc = ws_.process();
    auto an = ws_.analysis(entry_);
    std::string err;
    auto g = buildFunctionGraph(proc, an.get(), entry_, &err);
    if (!g) {
        info_->setText(QString::fromStdString(err));
        return;
    }
    // Nom de la fonction.
    QString fname;
    if (an)
        if (const AnalyzedFunction* f = an->functionAt(entry_); f && f->start == entry_) fname = QString::fromStdString(f->displayName());
    if (fname.isEmpty())
        if (auto* sym = ws_.symbols())
            if (auto hit = sym->lookup(entry_); hit && hit->start == entry_) fname = QString::fromStdString(hit->shortName);
    if (fname.isEmpty()) fname = QStringLiteral("sub_%1").arg(QString::number(entry_, 16).toUpper());
    address_->setText(fname);

    const size_t n = g->blocks.size();
    std::map<uint64_t, size_t> idx;
    for (size_t i = 0; i < n; ++i) idx[g->blocks[i].start] = i;
    std::vector<std::vector<std::pair<size_t, EdgeKind>>> succ(n);
    for (size_t i = 0; i < n; ++i)
        for (const BlockEdge& e : g->blocks[i].successors)
            if (auto it = idx.find(e.to); it != idx.end()) succ[i].push_back({it->second, e.kind});

    // Arêtes arrière (boucles) : vers un bloc encore sur la pile du parcours en profondeur.
    std::set<std::pair<size_t, size_t>> back;
    std::vector<int> state(n, 0); // 0 non vu, 1 sur la pile, 2 terminé
    std::vector<size_t> post;
    {
        std::vector<std::pair<size_t, size_t>> stack{{0, 0}};
        state[0] = 1;
        while (!stack.empty()) {
            auto& [v, k] = stack.back();
            if (k < succ[v].size()) {
                const size_t w = succ[v][k++].first;
                if (state[w] == 0) {
                    state[w] = 1;
                    stack.push_back({w, 0});
                } else if (state[w] == 1) {
                    back.insert({v, w});
                }
            } else {
                state[v] = 2;
                post.push_back(v);
                stack.pop_back();
            }
        }
    }
    // Couches : plus long chemin depuis l'entrée sans les arêtes arrière (ordre topologique inverse du suffixe).
    std::vector<int> layer(n, 0);
    for (auto it = post.rbegin(); it != post.rend(); ++it)
        for (auto& [w, k] : succ[*it])
            if (!back.count({*it, w})) layer[w] = std::max(layer[w], layer[*it] + 1);
    int layers = 0;
    for (size_t v = 0; v < n; ++v) layers = std::max(layers, layer[v] + 1);
    std::vector<std::vector<size_t>> rows(static_cast<size_t>(layers));
    for (auto it = post.rbegin(); it != post.rend(); ++it) rows[size_t(layer[*it])].push_back(*it);
    // Blocs jamais atteints par le parcours (ne devrait pas arriver) : en dernière couche.
    for (size_t v = 0; v < n; ++v)
        if (state[v] == 0) rows.back().push_back(v);

    // Éléments graphiques et tailles.
    const QFont font = theme::monospaceFont();
    std::vector<BlockItem*> items(n);
    SymbolTable* sym = ws_.symbols();
    for (size_t i = 0; i < n; ++i) {
        const BasicBlock& b = g->blocks[i];
        std::vector<Line> lines;
        for (const Instruction& ins : b.instructions) {
            Line l;
            l.address = ins.address;
            l.size = std::max<size_t>(ins.bytes.size(), 1);
            l.offset = QStringLiteral("+%1").arg(QString::number(ins.address - entry_, 16).toUpper(), 4, QLatin1Char('0'));
            l.mnemonic = QString::fromStdString(ins.mnemonic);
            l.operands = QString::fromStdString(ins.operands);
            l.color = ins.isCall ? theme::code::Call : ins.isRet ? theme::Bad : ins.isJump ? theme::code::Jump : theme::surfaces().TextDim;
            if (ins.target && sym) {
                if (ins.isCall) {
                    // Même nom que dans le CPU (strlen@plt, sub_…).
                    const std::string name = symbolicName(sym, ws_.analysis(*ins.target).get(), *ins.target);
                    if (!name.empty()) l.operands = QString::fromStdString(name);
                } else if (*ins.target >= entry_ && g->blockAt(*ins.target)) {
                    l.operands = QStringLiteral("+%1").arg(QString::number(*ins.target - entry_, 16).toUpper(), 4, QLatin1Char('0'));
                }
            }
            lines.push_back(std::move(l));
        }
        const QString title = i == 0 ? fname : QStringLiteral("%1+%2").arg(fname, QString::number(b.start - entry_, 16).toUpper());
        items[i] = new BlockItem(i, title, std::move(lines), font, i == 0, b.exits, marks_, &actions_);
        items[i]->setZValue(1);
        scene_->addItem(items[i]);
        blocks_.push_back(items[i]);
        blockStart_.push_back(b.start);
    }

    // Arêtes longues (plus d'une couche) : une chaîne de nœuds virtuels, un par couche traversée, qui
    // prennent part à l'ordre et au placement ; l'arête passe entre les blocs au lieu de les traverser.
    constexpr qreal VirtualWidth = 14;
    struct Link {
        size_t from, to;
        EdgeKind kind;
        size_t outIndex, outCount; // point de sortie sous le bloc source
        std::vector<size_t> via; // nœuds virtuels
    };
    std::vector<Link> edges;
    std::vector<int> nodeLayer(layer.begin(), layer.end());
    std::vector<std::vector<size_t>> up(n), down(n); // voisins pour l'ordre et le placement (arêtes avant)
    auto addLink = [&](size_t a, size_t b) {
        down[a].push_back(b);
        up[b].push_back(a);
    };
    size_t total = n;
    for (size_t v = 0; v < n; ++v)
        for (size_t k = 0; k < succ[v].size(); ++k) {
            const auto [w, kind] = succ[v][k];
            Link e{v, w, kind, k, succ[v].size(), {}};
            if (!back.count({v, w})) {
                size_t prev = v;
                for (int l = layer[v] + 1; l < layer[w]; ++l) {
                    const size_t d = total++;
                    nodeLayer.push_back(l);
                    up.emplace_back();
                    down.emplace_back();
                    rows[size_t(l)].push_back(d);
                    addLink(prev, d);
                    e.via.push_back(d);
                    prev = d;
                }
                addLink(prev, w);
            }
            edges.push_back(std::move(e));
        }
    auto width = [&](size_t v) { return v < n ? items[v]->size().width() : VirtualWidth; };

    // Ordre dans chaque couche : barycentre des voisins, quelques passes descendantes et montantes.
    std::vector<double> pos(total, 0);
    for (auto& r : rows)
        for (size_t k = 0; k < r.size(); ++k) pos[r[k]] = double(k);
    for (int pass = 0; pass < 8; ++pass) {
        const bool goingDown = pass % 2 == 0;
        for (int li = goingDown ? 1 : layers - 2; goingDown ? li < layers : li >= 0; li += goingDown ? 1 : -1) {
            auto& r = rows[size_t(li)];
            std::vector<std::pair<double, size_t>> key;
            for (size_t v : r) {
                const auto& nb = goingDown ? up[v] : down[v];
                double sum = 0;
                for (size_t u : nb) sum += pos[u];
                key.push_back({nb.empty() ? pos[v] : sum / double(nb.size()), v});
            }
            std::stable_sort(key.begin(), key.end(), [](auto& a, auto& b) { return a.first < b.first; });
            for (size_t k = 0; k < r.size(); ++k) {
                r[k] = key[k].second;
                pos[r[k]] = double(k);
            }
        }
    }

    // Coordonnées : chaque nœud sous le centre de ses parents, sans chevauchement dans la couche.
    std::vector<qreal> cx(total, 0), layerY(size_t(layers) + 1, 0), layerH(size_t(layers), 0);
    qreal y = 0;
    for (int li = 0; li < layers; ++li) {
        auto& r = rows[size_t(li)];
        qreal h = 0;
        for (size_t v : r) h = std::max(h, v < n ? items[v]->size().height() : qreal(0));
        layerY[size_t(li)] = y;
        layerH[size_t(li)] = h;
        std::vector<qreal> want(r.size());
        for (size_t k = 0; k < r.size(); ++k) {
            qreal sum = 0;
            for (size_t u : up[r[k]]) sum += cx[u];
            want[k] = up[r[k]].empty() ? 0 : sum / qreal(up[r[k]].size());
        }
        // Placement gauche → droite au plus près du souhait, puis recentrage du groupe.
        qreal x = -1e18, sumShift = 0;
        std::vector<qreal> left(r.size());
        for (size_t k = 0; k < r.size(); ++k) {
            const qreal w = width(r[k]);
            const qreal l = std::max(want[k] - w / 2, x);
            left[k] = l;
            x = l + w + (r[k] < n ? NodeGap : NodeGap / 3);
            sumShift += (l + w / 2) - want[k];
        }
        const qreal shift = r.empty() ? 0 : sumShift / qreal(r.size());
        for (size_t k = 0; k < r.size(); ++k) {
            const size_t v = r[k];
            cx[v] = left[k] - shift + width(v) / 2;
            if (v < n) items[v]->setPos(left[k] - shift, y);
        }
        y += h + LayerGap + 6 * std::min<int>(int(r.size()), 6);
    }

    // Places calculées, puis places choisies par l'utilisateur (session).
    autoPos_.resize(n);
    for (size_t i = 0; i < n; ++i) autoPos_[i] = items[i]->pos();

    // Arêtes : courbes vers le bas, par les nœuds virtuels ; les boucles ressortent par la gauche.
    int loop = 0;
    for (const Link& l : edges) {
        Edge e;
        e.from = l.from;
        e.to = l.to;
        const auto& instructions = g->blocks[e.from].instructions;
        if (!instructions.empty()) e.origin = instructions.back().address;
        e.kind = l.kind;
        e.outIndex = l.outIndex;
        e.outCount = l.outCount;
        e.back = back.count({l.from, l.to}) != 0;
        e.lane = e.back ? loop++ : int(edges_.size());
        if (!e.back) {
            const QPointF sp = items[e.from]->pos(), tp = items[e.to]->pos();
            const QSizeF sv = items[e.from]->size(), sw = items[e.to]->size();
            QPointF cur(sp.x() + sv.width() * qreal(e.outIndex + 1) / qreal(e.outCount + 1), sp.y() + sv.height());
            const QPointF to(tp.x() + sw.width() / 2, tp.y());
            QPainterPath path(cur);
            auto curveTo = [&](QPointF next) {
                const qreal dy = std::max<qreal>(20, (next.y() - cur.y()) / 2);
                path.cubicTo(QPointF(cur.x(), cur.y() + dy), QPointF(next.x(), next.y() - dy), next);
                cur = next;
            };
            for (size_t d : l.via) {
                const size_t li = size_t(nodeLayer[d]);
                curveTo(QPointF(cx[d], layerY[li]));
                path.lineTo(cx[d], layerY[li] + layerH[li]); // descente droite le long de la couche
                cur = QPointF(cx[d], layerY[li] + layerH[li]);
            }
            curveTo(to);
            e.autoPath = path;
        }
        e.line = scene_->addPath(QPainterPath(), QPen(edgeColor(e.kind), 1.4));
        e.line->setZValue(0);
        e.head = scene_->addPolygon(QPolygonF(), QPen(Qt::NoPen), edgeColor(e.kind));
        e.head->setZValue(0);
        edges_.push_back(std::move(e));
    }
    for (size_t i = 0; i < n; ++i)
        if (const QPointF d = ws_.graphBlockOffset(entry_, blockStart_[i]); !d.isNull()) items[i]->setPos(autoPos_[i] + d);
    for (Edge& e : edges_) routeEdge(e);
    updatePaths();
    reset_->setEnabled(ws_.hasGraphLayout(entry_));
    const QRectF bounds = scene_->itemsBoundingRect().adjusted(-60, -40, 60, 60);
    scene_->setSceneRect(bounds);
    size_t ins = 0;
    for (auto& b : g->blocks) ins += b.instructions.size();
    info_->setText(tr("%1 blocs · %2 instructions%3").arg(n).arg(ins).arg(g->truncated ? tr(" · tronqué") : QString()) +
                   (an ? QString() : tr(" · module non analysé : switchs non suivis")));
}

void GraphTool::updatePaths()
{
    const auto& paths = ws_.labPaths();
    marks_->paths = paths && !blocks_.empty() && (entry_ == paths->function || containsAddress(paths->function)) ? paths : nullptr;
    legend_->setVisible(bool(marks_->paths));
    partial_->setVisible(marks_->paths && marks_->paths->truncated);
    for (auto& e : edges_) {
        int mask = 0;
        if (marks_->paths) {
            const auto& edges = marks_->paths->edges;
            if (auto it = edges.find({e.origin, blockStart_[e.to]}); it != edges.end()) mask = it->second;
        }
        QColor color = mask ? pathColor(mask) : edgeColor(e.kind);
        if (marks_->paths && !mask) {
            color = theme::surfaces().TextDim;
            color.setAlpha(100);
        }
        e.line->setPen(QPen(color, mask ? 2.8 : 1.4));
        e.head->setBrush(color);
    }
    scene_->update();
}

void GraphTool::routeEdge(Edge& e)
{
    auto* a = static_cast<BlockItem*>(blocks_[e.from]);
    auto* b = static_cast<BlockItem*>(blocks_[e.to]);
    const QPointF sp = a->pos(), tp = b->pos();
    const QSizeF sv = a->size(), sw = b->size();
    const QPointF from(sp.x() + sv.width() * qreal(e.outIndex + 1) / qreal(e.outCount + 1), sp.y() + sv.height());
    const QPointF to(tp.x() + sw.width() / 2, tp.y());
    QPainterPath path(from);
    if (!e.back && sp == autoPos_[e.from] && tp == autoPos_[e.to]) {
        path = e.autoPath;
    } else if (e.back || to.y() < from.y() + 24) {
        // Boucle, ou bloc cible remonté au-dessus de la source : par la gauche des deux blocs.
        const qreal lx = std::min(sp.x(), tp.x()) - 20 - 10 * (e.lane % 8);
        path.lineTo(from.x(), from.y() + 12);
        path.lineTo(lx, from.y() + 12);
        path.lineTo(lx, to.y() - 14);
        path.lineTo(to.x(), to.y() - 14);
        path.lineTo(to);
    } else {
        const qreal dy = std::max<qreal>(20, (to.y() - from.y()) / 2);
        path.cubicTo(QPointF(from.x(), from.y() + dy), QPointF(to.x(), to.y() - dy), to);
    }
    e.line->setPath(path);
    e.head->setPolygon(QPolygonF{to, QPointF(to.x() - 4.5, to.y() - 8), QPointF(to.x() + 4.5, to.y() - 8)});
}

void GraphTool::blockMoved(size_t index, bool finished)
{
    if (index >= blocks_.size()) return;
    for (Edge& e : edges_)
        if (e.from == index || e.to == index) routeEdge(e);
    QGraphicsItem* b = blocks_[index];
    scene_->setSceneRect(scene_->sceneRect().united(b->sceneBoundingRect().adjusted(-60, -40, 60, 60)));
    if (!finished) return;
    ws_.setGraphBlockOffset(entry_, blockStart_[index], b->pos() - autoPos_[index]);
    reset_->setEnabled(ws_.hasGraphLayout(entry_));
}

void GraphTool::resetLayout()
{
    if (!entry_) return;
    ws_.clearGraphLayout(entry_);
    for (size_t i = 0; i < blocks_.size(); ++i) blocks_[i]->setPos(autoPos_[i]);
    for (Edge& e : edges_) routeEdge(e);
    scene_->setSceneRect(scene_->itemsBoundingRect().adjusted(-60, -40, 60, 60));
    reset_->setEnabled(false);
}

void GraphTool::rebuildKeepingView()
{
    const QPointF center = view_->mapToScene(view_->viewport()->rect().center());
    const QTransform t = view_->transform();
    rebuild();
    view_->setTransform(t);
    view_->centerOn(center);
}

bool GraphTool::containsAddress(uint64_t address) const
{
    for (QGraphicsItem* it : scene_->items())
        if (auto* b = dynamic_cast<BlockItem*>(it); b && b->contains(address)) return true;
    return false;
}

void GraphTool::updateMarks()
{
    marks_->ip = 0;
    marks_->breakpoints.clear();
    if (ws_.attached()) {
        DebugSession* dbg = ws_.debugger();
        for (const auto& b : dbg->breakpoints())
            if (b.kind == WatchKind::Execute) marks_->breakpoints[b.address] = b.enabled;
        if (dbg->stopped())
            if (auto r = dbg->registers(dbg->currentThread())) marks_->ip = r->rip;
    }
    scene_->update();
}

void GraphTool::select(uint64_t address)
{
    marks_->selected = address;
    ws_.setCodeCursor(address);
    view_->setFocus();
    scene_->update();
}

void GraphTool::writePatch(uint64_t address, const std::vector<uint8_t>& bytes)
{
    QString err;
    if (!writeCodePatch(ws_.process(), *ws_.patches(), address, bytes, &err)) {
        QMessageBox::warning(this, tr("Modifier l'instruction"), tr("Écriture impossible : ") + err);
        return;
    }
    ws_.notifyPatchesChanged(); // le graphe est reconstruit, le CPU redessiné
}

void GraphTool::editInstruction(uint64_t address)
{
    PatchDialog dlg(ws_.process(), address, true, [this](uint64_t a) { return overlapsCodePatch(*ws_.patches(), a); }, this);
    if (!dlg.valid() || dlg.exec() != QDialog::Accepted) return;
    if (dlg.choice() == PatchDialog::Choice::Apply) writePatch(dlg.address(), dlg.patch());
    else if (dlg.choice() == PatchDialog::Choice::Script) ws_.addScript(dlg.scriptDescription(), dlg.script());
}

void GraphTool::contextMenu(uint64_t a, const QPoint& screenPos)
{
    if (!ws_.isOpen()) return;
    const auto ins = disassembleOne(ws_.process(), a);
    QMenu m(this);
    m.addAction(theme::icon("cpu"), tr("Afficher dans le CPU"), this, [this, a] { actions_.open(a); })->setShortcut(Qt::Key_Return);
    m.addSeparator();
    m.addAction(tr("Modifier l'instruction…"), this, [this, a] { editInstruction(a); })->setShortcut(Qt::Key_F2);
    if (ins) {
        const size_t size = ins->bytes.size();
        m.addAction(tr("Remplacer par des NOP"), this, [this, a, size] { writePatch(a, std::vector<uint8_t>(size, 0x90)); });
        if (overlapsCodePatch(*ws_.patches(), a, size))
            m.addAction(tr("Restaurer le code d'origine"), this, [this, a] {
                QString error;
                if (!ws_.restorePatch(a, &error) && !error.isEmpty()) QMessageBox::warning(this, tr("Restaurer le code d'origine"), error);
            });
        if (ins->relativeBranch && !ins->isCall && ins->conditional) {
            auto* jp = m.addMenu(tr("Patch du saut"));
            const Instruction copy = *ins;
            auto patchJump = [this, copy](JumpPatch kind) {
                std::string err;
                if (auto bytes = jumpPatchBytes(copy, kind, &err)) writePatch(copy.address, *bytes);
                else QMessageBox::warning(this, tr("Patch du saut"), QString::fromStdString(err));
            };
            jp->addAction(tr("Inverser la condition"), this, [patchJump] { patchJump(JumpPatch::Invert); });
            jp->addAction(tr("Toujours sauter"), this, [patchJump] { patchJump(JumpPatch::Always); });
            jp->addAction(tr("Ne jamais sauter"), this, [patchJump] { patchJump(JumpPatch::Never); });
        }
    }
    m.addSeparator();
    const bool has = marks_->breakpoints.count(a) != 0;
    m.addAction(theme::icon("breakpoint"), has ? tr("Retirer le point d'arrêt") : tr("Point d'arrêt"), this,
                [this, a] { ws_.toggleBreakpoint(a); })
        ->setShortcut(Qt::Key_F5);
    if (ws_.stopped())
        m.addAction(theme::icon("runToCursor"), tr("Exécuter jusqu'ici"), this, [this, a] {
             ws_.debugger()->runTo(a);
             emit ws_.debugStateChanged();
         })->setShortcut(Qt::Key_F4);
    m.exec(screenPos);
}

void GraphTool::fit()
{
    view_->fitInView(scene_->sceneRect(), Qt::KeepAspectRatio);
    if (view_->transform().m11() > 1) view_->setTransform(QTransform());
}

QWidget* createGraphTool(Workspace& ws) { return new GraphTool(ws); }
