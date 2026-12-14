#include "titlebar.h"

#include "theme.h"

#include <QApplication>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QMenuBar>
#include <QMouseEvent>
#include <QPainter>
#include <QWindow>

namespace {
constexpr int kBarHeight = 34;
constexpr int kEdge = 5; // largeur des bords qui redimensionnent la fenêtre
} // namespace

CaptionButton::CaptionButton(Kind kind, QWidget* parent) : QAbstractButton(parent), kind_(kind)
{
    setFocusPolicy(Qt::NoFocus);
    setFixedSize(sizeHint());
    setToolTip(kind == Minimize ? tr("Réduire la fenêtre") : kind == Maximize ? tr("Agrandir la fenêtre") : tr("Fermer"));
    setAccessibleName(toolTip());
}

void CaptionButton::setRestore(bool restore)
{
    restore_ = restore;
    if (kind_ == Maximize) {
        setToolTip(restore ? tr("Restaurer la fenêtre") : tr("Agrandir la fenêtre"));
        setAccessibleName(toolTip());
    }
    update();
}

void CaptionButton::paintEvent(QPaintEvent*)
{
    const theme::SurfaceColors& s = theme::surfaces();
    QPainter p(this);
    const bool hot = underMouse();
    if (hot) p.fillRect(rect(), kind_ == Close ? QColor(196, 43, 28) : s.Raised);
    if (isDown()) p.fillRect(rect(), kind_ == Close ? QColor(160, 32, 20) : s.Raised.lighter(125));
    p.setPen(QPen(hot && kind_ == Close ? QColor(Qt::white) : hot ? s.Text : s.TextDim, 1.2));
    p.setRenderHint(QPainter::Antialiasing, kind_ == Close);
    const QPointF c = QRectF(rect()).center();
    const double h = 5; // demi-côté du glyphe
    switch (kind_) {
    case Minimize: p.drawLine(QPointF(c.x() - h, c.y() + 0.5), QPointF(c.x() + h, c.y() + 0.5)); break;
    case Maximize:
        if (restore_) {
            p.drawRect(QRectF(c.x() - h + 0.5, c.y() - h + 2.5, 2 * h - 2, 2 * h - 2));
            p.drawPolyline(QPolygonF{{c.x() - h + 2.5, c.y() - h + 0.5}, {c.x() + h + 0.5, c.y() - h + 0.5}, {c.x() + h + 0.5, c.y() + h - 2.5}});
        } else {
            p.drawRect(QRectF(c.x() - h + 0.5, c.y() - h + 0.5, 2 * h, 2 * h));
        }
        break;
    case Close:
        p.drawLine(QPointF(c.x() - h, c.y() - h), QPointF(c.x() + h, c.y() + h));
        p.drawLine(QPointF(c.x() - h, c.y() + h), QPointF(c.x() + h, c.y() - h));
        break;
    }
}

TitleBar::TitleBar(QWidget* window, QMenuBar* menus) : QWidget(window), window_(window), menus_(menus)
{
    setObjectName(QStringLiteral("TitleBar")); // style dans la feuille du thème (#TitleBar)
    setAttribute(Qt::WA_StyledBackground);
    setFixedHeight(kBarHeight);

    auto* l = new QHBoxLayout(this);
    l->setContentsMargins(8, 0, 0, 0);
    l->setSpacing(4);
    auto* icon = new QLabel;
    icon->setPixmap(window_->windowIcon().pixmap(20, 20));
    icon->setAttribute(Qt::WA_TransparentForMouseEvents);
    l->addWidget(icon);
    menus_->setParent(this);
    menus_->setNativeMenuBar(false); // dans la barre, même avec un menu global (KDE, macOS)
    menus_->installEventFilter(this);
    l->addWidget(menus_, 0, Qt::AlignVCenter);
    l->addStretch(1);
    minimize_ = new CaptionButton(CaptionButton::Minimize);
    maximize_ = new CaptionButton(CaptionButton::Maximize);
    auto* close = new CaptionButton(CaptionButton::Close);
    for (CaptionButton* b : {minimize_, maximize_, close}) l->addWidget(b);
    connect(minimize_, &QAbstractButton::clicked, window_, &QWidget::showMinimized);
    connect(maximize_, &QAbstractButton::clicked, this, &TitleBar::toggleMaximized);
    connect(close, &QAbstractButton::clicked, window_, &QWidget::close); // closeEvent demande d'enregistrer
    connect(window_, &QWidget::windowIconChanged, icon, [icon](const QIcon& i) { icon->setPixmap(i.pixmap(20, 20)); });

    // Titre au centre de la barre, au-dessus des autres éléments, sans capter la souris
    title_ = new QLabel(this);
    title_->setObjectName(QStringLiteral("TitleBarText"));
    title_->setAlignment(Qt::AlignCenter);
    title_->setAttribute(Qt::WA_TransparentForMouseEvents);
    connect(window_, &QWidget::windowTitleChanged, this, [this] { placeTitle(); });
}

QString TitleBar::shownTitle() const
{
    return title_->text();
}

void TitleBar::windowStateChanged()
{
    maximize_->setRestore(window_->isMaximized() || window_->isFullScreen());
}

void TitleBar::toggleMaximized()
{
    if (window_->isMaximized()) window_->showNormal();
    else window_->showMaximized();
}

void TitleBar::startMove()
{
    if (QWindow* w = window_->windowHandle()) w->startSystemMove();
}

// Le titre est centré sur la barre ; s'il touche les menus ou les boutons, il se centre dans la place libre,
// raccourci au besoin.
void TitleBar::placeTitle()
{
    const QString text = window_->windowTitle();
    const QFontMetrics fm(title_->font());
    const int left = menus_->geometry().left() + menus_->sizeHint().width() + 16;
    const int right = minimize_->geometry().left() - 16;
    const int full = fm.horizontalAdvance(text) + 2; // marge : la largeur arrondie peut couper le dernier caractère
    QRect r(0, 0, std::min(full, std::max(0, right - left)), height());
    r.moveCenter(rect().center());
    if (r.left() < left) r.moveLeft(left);
    if (r.right() > right) r.moveRight(right);
    title_->setGeometry(r);
    title_->setText(fm.elidedText(text, Qt::ElideMiddle, r.width()));
    title_->raise();
}

void TitleBar::resizeEvent(QResizeEvent*)
{
    placeTitle();
}

void TitleBar::mousePressEvent(QMouseEvent* e)
{
    if (e->button() == Qt::LeftButton) startMove();
}

void TitleBar::mouseDoubleClickEvent(QMouseEvent* e)
{
    if (e->button() == Qt::LeftButton) toggleMaximized();
}

// La partie vide de la barre de menus déplace aussi la fenêtre ; le titre suit la place qu'elle prend
// (taille de police changée par Affichage › Agrandir, menus ajoutés par un greffon…).
bool TitleBar::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == menus_ && (event->type() == QEvent::MouseButtonPress || event->type() == QEvent::MouseButtonDblClick)) {
        auto* e = static_cast<QMouseEvent*>(event);
        if (e->button() == Qt::LeftButton && !menus_->actionAt(e->position().toPoint())) {
            if (event->type() == QEvent::MouseButtonDblClick) toggleMaximized();
            else startMove();
            return true;
        }
    }
    if (watched == menus_ && (event->type() == QEvent::LayoutRequest || event->type() == QEvent::Resize ||
                              event->type() == QEvent::FontChange || event->type() == QEvent::StyleChange))
        placeTitle();
    return QWidget::eventFilter(watched, event);
}

FrameEdges::FrameEdges(QWidget* window) : QObject(window), window_(window) {}

Qt::Edges FrameEdges::edgesAt(QPointF pos) const
{
    if (window_->isMaximized() || window_->isFullScreen()) return {};
    Qt::Edges edges;
    if (pos.x() < kEdge) edges |= Qt::LeftEdge;
    if (pos.x() >= window_->width() - kEdge) edges |= Qt::RightEdge;
    if (pos.y() < kEdge) edges |= Qt::TopEdge;
    if (pos.y() >= window_->height() - kEdge) edges |= Qt::BottomEdge;
    return edges;
}

void FrameEdges::setCursorFor(Qt::Edges edges)
{
    Qt::CursorShape shape = Qt::ArrowCursor;
    if (edges == (Qt::LeftEdge | Qt::TopEdge) || edges == (Qt::RightEdge | Qt::BottomEdge)) shape = Qt::SizeFDiagCursor;
    else if (edges == (Qt::RightEdge | Qt::TopEdge) || edges == (Qt::LeftEdge | Qt::BottomEdge)) shape = Qt::SizeBDiagCursor;
    else if (edges & (Qt::LeftEdge | Qt::RightEdge)) shape = Qt::SizeHorCursor;
    else if (edges & (Qt::TopEdge | Qt::BottomEdge)) shape = Qt::SizeVerCursor;
    if (edges && !overridden_) {
        QApplication::setOverrideCursor(shape);
        overridden_ = true;
    } else if (edges && overridden_) {
        QApplication::changeOverrideCursor(shape);
    } else if (!edges && overridden_) {
        QApplication::restoreOverrideCursor();
        overridden_ = false;
    }
}

// Filtre posé sur la QWindow de la fenêtre : elle reçoit tous les mouvements, même au-dessus des panneaux
bool FrameEdges::eventFilter(QObject* watched, QEvent* event)
{
    switch (event->type()) {
    case QEvent::MouseMove: {
        auto* e = static_cast<QMouseEvent*>(event);
        if (e->buttons() == Qt::NoButton) setCursorFor(edgesAt(e->position()));
        break;
    }
    case QEvent::MouseButtonPress: {
        auto* e = static_cast<QMouseEvent*>(event);
        const Qt::Edges edges = edgesAt(e->position());
        if (e->button() == Qt::LeftButton && edges) {
            static_cast<QWindow*>(watched)->startSystemResize(edges);
            return true;
        }
        break;
    }
    case QEvent::Leave: setCursorFor({}); break;
    default: break;
    }
    return QObject::eventFilter(watched, event);
}
