#include "tabfit.h"

#include <DockAreaTabBar.h>
#include <DockAreaTitleBar.h>
#include <DockAreaWidget.h>
#include <DockWidgetTab.h>

#include <QAbstractButton>
#include <QCoreApplication>
#include <QEvent>
#include <QLabel>
#include <QLayout>
#include <QStyle>
#include <QTimer>

#include <vector>

namespace {
// Marge retirée à un onglet réduit à son icône : voir « compact » dans theme::dockStyleSheet().
constexpr int CompactGain = 14;
bool isCompact(const QWidget* tab) { return tab->property("compact").toBool(); }
} // namespace

TabFit::TabFit(ads::CDockAreaWidget* area) : QObject(area), area_(area)
{
    auto* tabs = area->titleBar()->tabBar();
    area->titleBar()->installEventFilter(this);
    connect(tabs, &ads::CDockAreaTabBar::currentChanged, this, [this] { schedule(); });
    connect(tabs, &ads::CDockAreaTabBar::tabInserted, this, [this] { schedule(); });
    connect(tabs, &ads::CDockAreaTabBar::removingTab, this, [this] { schedule(); });
    connect(tabs, &ads::CDockAreaTabBar::tabOpened, this, [this] { schedule(); });
    connect(tabs, &ads::CDockAreaTabBar::tabClosed, this, [this] { schedule(); });
    connect(tabs, &ads::CDockAreaTabBar::tabMoved, this, [this] { schedule(); });
    schedule();
}

bool TabFit::eventFilter(QObject* watched, QEvent* event)
{
    if (event->type() == QEvent::Resize || event->type() == QEvent::Show || event->type() == QEvent::StyleChange) schedule();
    return QObject::eventFilter(watched, event);
}

void TabFit::schedule()
{
    if (scheduled_) return;
    scheduled_ = true;
    QTimer::singleShot(0, this, [this] {
        scheduled_ = false;
        fit();
    });
}

void TabFit::fit()
{
    if (!area_) return;
    auto* bar = area_->titleBar();
    auto* tabs = bar->tabBar();
    // Place comptée sur la barre entière, moins ses boutons : celle de la zone des onglets dépend des titres
    // montrés, et le calcul oscillerait.
    int room = bar->width() - 4;
    for (auto* b : bar->findChildren<QAbstractButton*>(Qt::FindDirectChildrenOnly))
        if (!b->isHidden()) room -= b->sizeHint().width() + 2;

    struct Tab {
        ads::CDockWidgetTab* tab;
        QLabel* title;
        int titleWidth;
        bool show;
    };
    std::vector<Tab> list;
    auto use = [&room](Tab& t) {
        t.show = true;
        room -= t.titleWidth;
    };
    for (int i = 0; i < tabs->count(); ++i) {
        auto* tab = tabs->tab(i);
        if (!tab || !tabs->isTabOpen(i)) continue;
        auto* title = tab->findChild<QLabel*>(QStringLiteral("dockWidgetTabLabel"));
        if (!title) continue;
        Tab t{tab, title, title->sizeHint().width() + 2 + CompactGain, false};
        room -= tab->sizeHint().width() - (title->isHidden() ? 0 : title->sizeHint().width());
        room += isCompact(tab) ? 0 : CompactGain;
        if (tab->isActiveTab() || tab->icon().isNull()) use(t); // sans icône, il ne resterait rien
        list.push_back(t);
    }
    for (Tab& t : list)
        if (!t.show && t.titleWidth <= room) use(t);
    for (const Tab& t : list) {
        // Titre de l'onglet courant toujours entier : s'il le faut, ce sont les dernières icônes qui sortent de la
        // barre (molette, ou menu des onglets).
        t.title->setMinimumWidth(t.tab->isActiveTab() ? t.title->sizeHint().width() : 0);
        if (t.title->isHidden() != t.show && isCompact(t.tab) != t.show) continue;
        t.title->setVisible(t.show);
        t.tab->setProperty("compact", !t.show);
        t.tab->style()->unpolish(t.tab);
        t.tab->style()->polish(t.tab);
        QEvent change(QEvent::StyleChange); // QFrame ne relit ses marges qu'à cet événement
        QCoreApplication::sendEvent(t.tab, &change);
        if (auto* layout = t.tab->layout()) layout->invalidate();
        t.tab->updateGeometry();
    }
}
