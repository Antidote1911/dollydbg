// Barre de titre dessinée par DollyDbg, comme celle d'Imagine : icône de l'application, menus, titre au
// centre, boutons Réduire, Agrandir et Fermer. La fenêtre n'a pas de cadre du système : la barre la déplace,
// et ses bords la redimensionnent (FrameEdges). Couleurs tirées du thème (contraste renforcé compris).
#pragma once

#include <QAbstractButton>
#include <QObject>
#include <QWidget>

class QLabel;
class QMenuBar;

// Bouton de fenêtre, au glyphe fin dessiné à la main ; Fermer rougit au survol.
class CaptionButton : public QAbstractButton {
    Q_OBJECT
public:
    enum Kind { Minimize, Maximize, Close };
    CaptionButton(Kind kind, QWidget* parent = nullptr);
    Kind kind() const { return kind_; }
    void setRestore(bool restore);
    bool restore() const { return restore_; }
    QSize sizeHint() const override { return {46, 34}; }

protected:
    void paintEvent(QPaintEvent*) override;
    void enterEvent(QEnterEvent*) override { update(); }
    void leaveEvent(QEvent*) override { update(); }

private:
    Kind kind_;
    bool restore_ = false;
};

class TitleBar : public QWidget {
    Q_OBJECT
public:
    TitleBar(QWidget* window, QMenuBar* menus);
    QMenuBar* menus() const { return menus_; }
    // Texte affiché (élidé au besoin)
    QString shownTitle() const;
    // Agrandie ou non : le bouton du milieu dessine « Agrandir » ou « Restaurer »
    void windowStateChanged();

protected:
    void mousePressEvent(QMouseEvent*) override;
    void mouseDoubleClickEvent(QMouseEvent*) override;
    void resizeEvent(QResizeEvent*) override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void placeTitle();
    void toggleMaximized();
    void startMove();

    QWidget* window_;
    QMenuBar* menus_;
    QLabel* title_;
    CaptionButton* minimize_;
    CaptionButton* maximize_;
};

// Redimensionnement d'une fenêtre sans cadre par ses bords : curseur adapté sur les derniers pixels, et
// redimensionnement confié au gestionnaire de fenêtres (QWindow::startSystemResize).
class FrameEdges : public QObject {
public:
    explicit FrameEdges(QWidget* window);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    Qt::Edges edgesAt(QPointF pos) const;
    void setCursorFor(Qt::Edges edges);

    QWidget* window_;
    bool overridden_ = false;
};
