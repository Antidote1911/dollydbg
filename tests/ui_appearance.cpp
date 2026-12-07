#include "mainwindow.h"
#include "debugger.hpp"
#include "debuggerpanels.h"
#include "disasmview.h"
#include "process.hpp"
#include "theme.h"
#include "workspace.h"

#include <DockWidget.h>

#include <QAccessible>
#include <QAction>
#include <QKeyEvent>
#include <QLineEdit>
#include <QApplication>
#include <QButtonGroup>
#include <QComboBox>
#include <QPlainTextEdit>
#include <QElapsedTimer>
#include <QTableView>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QTimer>
#include <QSettings>
#include <QToolButton>

#include <cstdio>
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

// Fenêtre de trace : un million d'instructions s'ouvrent aussitôt (modèle paresseux), et les filtres structurés
// retiennent les bonnes lignes.
static bool testTraceDialog()
{
    using namespace cm;
    // Cycle de six instructions : xor eax, ecx ; call ; mov [mémoire] (écriture) ; nop ; jne ; ret.
    const std::vector<std::vector<uint8_t>> code = {{0x31, 0xC8}, {0xE8, 0, 0, 0, 0}, {0x89, 0x03}, {0x90}, {0x75, 0x00}, {0xC3}};
    const size_t n = 1'000'000;
    std::vector<TraceEntry> log(n);
    uint64_t rax = 1;
    for (size_t i = 0; i < n; ++i) {
        const size_t k = i % code.size();
        TraceEntry& e = log[i];
        e.address = 0x401000 + k * 8;
        e.length = static_cast<uint8_t>(code[k].size());
        std::copy(code[k].begin(), code[k].end(), e.bytes.begin());
        e.regs.rax = rax;
        e.regs.rip = e.address;
        if (k == 0) ++rax; // le xor modifie rax : visible à l'entrée suivante
        if (k == 2) {
            e.memAddress = 0x7FFD1000;
            e.memSize = 4;
            e.memWrite = e.memDone = true;
            e.memAfter = i;
        }
    }
    Process proc;
    QElapsedTimer timer;
    timer.start();
    auto* dlg = new TraceDialog(proc, nullptr, std::move(log));
    dlg->show();
    QApplication::processEvents();
    const qint64 openMs = timer.elapsed();
    QTableView* table = nullptr; // la liste des instructions, pas le tableau des adresses les plus exécutées
    for (auto* t : dlg->findChildren<QTableView*>())
        if (!qobject_cast<QTableWidget*>(t)) table = t;
    auto* filter = dlg->findChild<QLineEdit*>();
    if (!table || !filter || table->model()->rowCount() != static_cast<int>(n)) {
        std::fprintf(stderr, "\nTrace dialog: table, filter or rows missing");
        return false;
    }
    if (openMs > 3000) {
        std::fprintf(stderr, "\nTrace dialog: %lld ms to open a million instructions", static_cast<long long>(openMs));
        return false;
    }
    auto cell = [&](int row, int column) { return table->model()->index(row, column).data().toString(); };
    if (cell(0, 2) != "xor eax, ecx" || !cell(0, 3).contains("rax=2") || !cell(2, 4).startsWith("[7FFD1000]") || cell(5, 2) != "ret") {
        std::fprintf(stderr, "\nTrace dialog: unexpected cell text '%s' / '%s' / '%s'", qPrintable(cell(0, 2)), qPrintable(cell(0, 3)), qPrintable(cell(2, 4)));
        return false;
    }
    auto rowsFor = [&](const char* text) {
        filter->setText(QString::fromUtf8(text));
        emit filter->returnPressed();
        QApplication::processEvents();
        return table->model()->rowCount();
    };
    const int sixth = static_cast<int>(n / code.size()); // 166 666 cycles complets, plus quatre instructions
    struct Case {
        const char* filter;
        int rows;
    };
    const Case cases[] = {{"type:call", sixth + 1}, {"type:ret", sixth}, {"type:jcc", sixth}, {"type:xor", sixth + 1},
                          {"reg:rax", sixth + 1},   {"mem:w", sixth + 1}, {"mem:r", 0},       {"mem:7FFD1002", sixth + 1},
                          {"addr:401000-401008", 2 * (sixth + 1)}, {"addr:401010 mem:w", sixth + 1}, {"type:call mem", 0},
                          {"nop", sixth + 1},       {"", static_cast<int>(n)}};
    for (const Case& c : cases) {
        const int rows = rowsFor(c.filter);
        if (rows != c.rows) {
            std::fprintf(stderr, "\nTrace dialog: filter '%s' kept %d rows, expected %d", c.filter, rows, c.rows);
            return false;
        }
    }
    std::fprintf(stderr, "\nTrace dialog: %zu instructions opened in %lld ms", n, static_cast<long long>(openMs));
    delete dlg;
    return true;
}

// Panneau Assistant : présent, avec sa liste de modèles et sa zone de question. $DOLLYDBG_GRAB : dossier où
// enregistrer une image du panneau.
static bool testAssistantPanel(MainWindow& window)
{
    QWidget* panel = nullptr; // cherché parmi tous les widgets : un panneau fermé n'est pas forcément dans la fenêtre
    for (QWidget* w : QApplication::allWidgets())
        if (w->objectName() == "AssistantTool") panel = w;
    if (!panel || !panel->findChild<QComboBox*>() || panel->findChildren<QPlainTextEdit*>().size() != 2) {
        std::fprintf(stderr, "\nAssistant panel missing or incomplete (panel %d, combo %d, text areas %d)\n", panel != nullptr,
                     panel && panel->findChild<QComboBox*>(), panel ? int(panel->findChildren<QPlainTextEdit*>().size()) : 0);
        return false;
    }
    const QByteArray dir = qgetenv("DOLLYDBG_GRAB");
    if (!dir.isEmpty()) {
        if (auto* ws = window.findChild<Workspace*>()) emit ws->toolRequested("assistant");
        QApplication::processEvents();
        panel->grab().save(QString::fromLocal8Bit(dir) + "/assistant.png");
        window.grab().save(QString::fromLocal8Bit(dir) + "/window.png");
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
        const bool ok = testAppearance(window) && testKeyboardAccess(window) && testTraceDialog() && testAssistantPanel(window);
        settings.remove();
        // Comme le smoke test ADS, quitter avant la destruction des conteneurs flottants hors écran.
        std::exit(ok ? 0 : 1);
    });
    return app.exec();
}
