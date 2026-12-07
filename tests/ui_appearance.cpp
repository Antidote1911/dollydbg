#include "mainwindow.h"
#include "disasmview.h"
#include "theme.h"

#include <DockWidget.h>

#include <QAccessible>
#include <QAction>
#include <QKeyEvent>
#include <QLineEdit>
#include <QApplication>
#include <QButtonGroup>
#include <QTemporaryDir>
#include <QTimer>
#include <QSettings>
#include <QToolButton>

#include <cstdlib>

static bool testAppearance(MainWindow& window)
{
    auto action = [&](const char* label) -> QAction* {
        for (auto* a : window.findChildren<QAction*>())
            if (a->text() == MainWindow::tr(label)) return a;
        return nullptr;
    };
    auto* enlarge = action("Agrandir");
    auto* reduce = action("Réduire");
    auto* reset = action("Réinitialiser");
    auto* contrast = action("Contraste renforcé");
    auto* cpu = window.findChild<DisasmView*>();
    auto* pages = window.findChild<QWidget*>("PageBar");
    auto* page = pages ? pages->findChild<QToolButton*>() : nullptr;
    if (!enlarge || !reduce || !reset || !contrast || !cpu || !page) {
        qCritical("Appearance controls or views missing");
        return false;
    }
    auto trigger = [](QAction* a) {
        a->trigger();
        QApplication::processEvents();
    };
    const auto background = [&] { return cpu->viewport()->grab().toImage().pixelColor(4, 4); };
    if (!contrast->isChecked() || background() != Qt::black || cpu->font().pixelSize() != 16) {
        qCritical("Saved appearance was not applied at startup");
        return false;
    }
    trigger(contrast);
    trigger(reset);
    const int cpuSize = cpu->font().pixelSize();
    const int pageSize = page->font().pixelSize();
    trigger(enlarge);
    if (cpu->font().pixelSize() <= cpuSize || page->font().pixelSize() <= pageSize) {
        qCritical("CPU or page font did not grow");
        return false;
    }
    const QColor normal = background();
    trigger(contrast);
    if (background() != Qt::black || normal == background() || cpu->font().pixelSize() <= cpuSize) {
        qCritical("High contrast did not change the rendered CPU background or preserve the font");
        return false;
    }
    trigger(reduce);
    if (cpu->font().pixelSize() != cpuSize || background() != Qt::black) {
        qCritical() << "Reduce:" << cpuSize << cpu->font().pixelSize() << background();
        return false;
    }
    trigger(contrast);
    trigger(enlarge);
    trigger(reset);
    if (background() != normal || cpu->font().pixelSize() != cpuSize ||
        page->font().pixelSize() != pageSize || QSettings().contains("ui/fontSize")) {
        qCritical("Appearance did not return to its defaults");
        return false;
    }
    return true;
}

static bool testKeyboardAccess(MainWindow& window)
{
    auto* cpuPanel = window.findChild<ads::CDockWidget*>("cpu");
    auto cycle = [](bool reverse) {
        const auto modifiers = reverse ? Qt::ControlModifier | Qt::ShiftModifier : Qt::ControlModifier;
        QWidget* focus = QApplication::focusWidget();
        if (!focus) return;
        QKeyEvent press(QEvent::KeyPress, Qt::Key_Tab, modifiers);
        QApplication::sendEvent(focus, &press);
        QKeyEvent release(QEvent::KeyRelease, Qt::Key_Tab, modifiers);
        QApplication::sendEvent(focus, &release);
        QApplication::processEvents();
    };
    auto* cpu = cpuPanel ? cpuPanel->widget()->findChild<DisasmView*>() : nullptr;
    if (!cpu || !cpu->isVisible()) {
        qCritical("CPU view missing or hidden");
        return false;
    }
    cpu->setFocus();
    cycle(false);
    QWidget* next = QApplication::focusWidget();
    if (!next || cpuPanel->isAncestorOf(next) || !(next->focusPolicy() & Qt::TabFocus)) {
        qCritical("Ctrl+Tab did not focus a control in another panel");
        return false;
    }
    cycle(true);
    if (QApplication::focusWidget() != cpu) {
        qCritical("Ctrl+Shift+Tab did not return to the CPU view");
        return false;
    }
    auto* pages = window.findChild<QWidget*>("PageBar");
    auto* button = pages ? pages->findChild<QToolButton*>() : nullptr;
    auto* hexPage = button && button->group() ? button->group()->button(MainWindow::PageHex) : nullptr;
    if (!hexPage) return false;
    hexPage->click();
    QApplication::processEvents();
    auto* search = window.findChild<ads::CDockWidget*>("hexsearch");
    auto* templates = window.findChild<ads::CDockWidget*>("templates");
    if (!search || !templates) {
        qCritical("Hex search or templates panel missing");
        return false;
    }

    const auto nameOf = [](QWidget* w) {
        auto* iface = QAccessible::queryAccessibleInterface(w);
        return iface ? iface->text(QAccessible::Name) : QString();
    };
    const auto edits = search->widget()->findChildren<QLineEdit*>();
    if (edits.size() < 2) return false;
    for (auto* edit : edits) {
        if (nameOf(edit).isEmpty()) {
            qCritical("Unnamed search field");
            return false;
        }
    }
    auto* bar = templates->widget()->findChild<QWidget*>("ToolBarStrip");
    if (!bar) return false;
    const auto buttons = bar->findChildren<QToolButton*>(Qt::FindDirectChildrenOnly);
    if (buttons.isEmpty()) return false;
    for (auto* tool : buttons) {
        if (nameOf(tool).isEmpty() || !(tool->focusPolicy() & Qt::TabFocus)) {
            qCritical("Template toolbar button lacks an accessible name or keyboard focus");
            return false;
        }
    }
    return true;
}

int runUiAppearanceTest(QApplication& app)
{
    QTemporaryDir settings;
    if (!settings.isValid()) return 1;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    QSettings().setValue("ui/fontSize", 12);
    QSettings().setValue("ui/highContrast", true);
    theme::apply(app);
    MainWindow window;
    window.show();
    QTimer::singleShot(0, &window, [&] {
        const bool ok = testAppearance(window) && testKeyboardAccess(window);
        settings.remove();
        // Comme le smoke test ADS, quitter avant la destruction des conteneurs flottants hors écran.
        std::exit(ok ? 0 : 1);
    });
    return app.exec();
}
