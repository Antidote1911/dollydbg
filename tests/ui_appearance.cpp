#include "mainwindow.h"
#include "assistant.h"
#include "assistanttool.h"
#include "debugger.hpp"
#include "debuggerpanels.h"
#include "disasmview.h"
#include "process.hpp"
#include "theme.h"
#include "workspace.h"

#include <DockWidget.h>

#include <QAccessible>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTextBlock>
#include <QTextCursor>
#include <QTextDocument>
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
#include <functional>
#include <csignal>
#include <QSet>
#include <QMenu>
#include <QMenuBar>
#include <QFileDialog>
#include "accessibility.h"
#include <QToolButton>

#include <cstdio>
#include <cstdlib>
#include <memory>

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
    std::fprintf(stderr, "\nTrace dialog: %zu instructions opened in %lld ms\n", n, static_cast<long long>(openMs));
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

// Boucle de l'assistant contre un faux serveur Ollama qui rejoue une conversation écrite d'avance : appel d'outil
// déclaré, appel écrit en JSON dans le texte, action annoncée sans appel (relance), premier jet puis passe de
// vérification, enfin erreur du serveur.
static bool testAssistantLoop(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    if (!ws) return false;
    auto line = [](const QJsonObject& message) {
        return QJsonDocument(QJsonObject{{"message", message}, {"done", false}}).toJson(QJsonDocument::Compact) + '\n';
    };
    auto say = [&](const QString& text) { return line(QJsonObject{{"role", "assistant"}, {"content", text}}); };
    const QByteArray done = "{\"done\":true}\n";
    const QList<QByteArray> script = {
        line(QJsonObject{{"role", "assistant"}, {"content", ""},
                         {"tool_calls", QJsonArray{QJsonObject{{"function", QJsonObject{{"name", "list_functions"}, {"arguments", QJsonObject{}}}}}}}}) + done,
        say("Je regarde. ") + say("```json\n{\"name\": \"debug_state\", \"arguments\": {}}\n```") + done,
        say("La pile est lue. Je vais maintenant lire main.") + done,
        say("Premier ") + say("jet.") + done,
        say("Réponse ") + say("vérifiée.") + done,
    };
    QList<QByteArray> requests; // corps reçus, dans l'ordre
    QTcpServer server;
    if (!server.listen(QHostAddress::LocalHost)) return false;
    QObject::connect(&server, &QTcpServer::newConnection, &server, [&] {
        QTcpSocket* socket = server.nextPendingConnection();
        auto buffer = std::make_shared<QByteArray>();
        QObject::connect(socket, &QTcpSocket::readyRead, socket, [&, socket, buffer] {
            *buffer += socket->readAll();
            const qsizetype head = buffer->indexOf("\r\n\r\n");
            if (head < 0) return;
            static const QRegularExpression length(QStringLiteral("Content-Length: *(\\d+)"), QRegularExpression::CaseInsensitiveOption);
            const auto m = length.match(QString::fromLatin1(buffer->left(head)));
            if (buffer->size() < head + 4 + (m.hasMatch() ? m.captured(1).toLongLong() : 0)) return;
            requests << buffer->mid(head + 4);
            const qsizetype n = requests.size() - 1;
            if (n < script.size())
                socket->write("HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n" + script[n]);
            else // au-delà du scénario : erreur, comme un modèle absent
                socket->write("HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"error\":\"model 'absent' not found\"}");
            socket->disconnectFromHost();
        });
        QObject::connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
    });
    Assistant::setServerUrl(QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort()));
    Assistant::setModel(QStringLiteral("faux"));
    Assistant assistant(*ws);
    QString answer, error;
    QStringList tools;
    bool finished = false, revised = false;
    QObject::connect(&assistant, &Assistant::textAdded, [&](const QString& t) { answer += t; });
    QObject::connect(&assistant, &Assistant::toolCalled, [&](const QString& name, const QString&, const QString&) { tools << name; answer.clear(); });
    QObject::connect(&assistant, &Assistant::revising, [&] { revised = true; answer.clear(); });
    QObject::connect(&assistant, &Assistant::finished, [&] { finished = true; });
    QObject::connect(&assistant, &Assistant::failed, [&](const QString& e) { error = e; finished = true; });
    auto wait = [&] {
        QElapsedTimer t;
        t.start();
        while (!finished && t.elapsed() < 10000) QApplication::processEvents(QEventLoop::AllEvents, 50);
        const bool ok = finished;
        finished = false;
        return ok;
    };
    assistant.ask(QStringLiteral("Pourquoi ?"));
    const bool ended = wait();
    const bool verifyAsked = requests.size() == 5 && requests[4].contains("Before this answer is shown") && requests[1].contains("\"role\":\"tool\"") &&
                             requests[3].contains("You announced what you would do next") && !requests[2].contains("You announced");
    if (!ended || !error.isEmpty() || tools != QStringList{"list_functions", "debug_state"} || !revised || answer != QStringLiteral("Réponse vérifiée.") || !verifyAsked) {
        std::fprintf(stderr, "\nAssistant loop: ended %d, error '%s', tools '%s', revised %d, answer '%s', requests %lld, verification asked %d\n", ended,
                     qPrintable(error), qPrintable(tools.join(',')), revised, qPrintable(answer), static_cast<long long>(requests.size()), verifyAsked);
        return false;
    }
    assistant.ask(QStringLiteral("Et ensuite ?"));
    if (!wait() || !error.contains(QStringLiteral("model 'absent' not found")) || assistant.busy()) {
        std::fprintf(stderr, "\nAssistant loop: server error not reported ('%s')\n", qPrintable(error));
        return false;
    }
    return true;
}

// Mise en forme de la réponse : marques Markdown retirées, gras et code repérés par leur format.
static bool testAssistantMarkdown()
{
    QTextDocument doc;
    QTextCursor c(&doc);
    insertMarkdown(c, QStringLiteral("## Cause\nLa fonction **`average`** divise par `n`, et rbp*4 reste.\n- premier\n```cpp\nint x = 0;\n```\nfin"));
    const QString text = doc.toPlainText();
    const QString expected = QStringLiteral("Cause\nLa fonction average divise par n, et rbp*4 reste.\n• premier\nint x = 0;\nfin");
    bool boldCode = false;
    for (QTextBlock b = doc.begin(); b.isValid(); b = b.next())
        for (auto it = b.begin(); !it.atEnd(); ++it)
            if (it.fragment().text() == QLatin1String("average")) boldCode = it.fragment().charFormat().fontWeight() == QFont::Bold;
    if (text != expected || !boldCode) {
        std::fprintf(stderr, "\nAssistant Markdown: got '%s', bold code %d\n", qPrintable(text), boldCode);
        return false;
    }
    if (const QByteArray dir = qgetenv("DOLLYDBG_GRAB"); !dir.isEmpty()) {
        QPlainTextEdit view;
        view.setFont(theme::monospaceFont());
        view.resize(560, 300);
        QTextCursor v(view.document());
        insertMarkdown(v, QStringLiteral("Le programme plante à cause d'une **division par zéro** dans `average`.\n\n"
                                         "## Cause\n- `countAbove(scores, 3, 20)` renvoie **0** : aucun score ne dépasse 20.\n"
                                         "- `main` passe ce 0 à `average` comme `n`.\n\n```cpp\nreturn sum / n;\n```\nVérifiez `n` avant de diviser."));
        view.grab().save(QString::fromLocal8Bit(dir) + "/assistant-markdown.png");
    }
    return true;
}

// Audit des noms accessibles : chaque entrée de menu « … » (elle ouvre un dialogue) est déclenchée, et le
// dialogue qui s'ouvre est inspecté puis fermé. Un contrôle visible sans nom (ni texte, ni libellé associé, ni
// nom trouvé dans son entourage) est signalé.
static bool testDialogNames(MainWindow& window)
{
    QStringList problems;
    QSet<QString> seen;
    int audited = 0;
    auto inspect = [&](QWidget* w, const QString& from) {
        if (!w || qobject_cast<QFileDialog*>(w) || seen.contains(w->windowTitle() + from)) return;
        seen.insert(w->windowTitle() + from);
        ++audited;
        accessibility::nameControls(w); // comme à l'affichage (le filtre agit après un tour de boucle)
        for (const QString& c : accessibility::unnamedControls(w)) problems << QStringLiteral("%1 › %2 : %3").arg(from, w->windowTitle(), c);
    };
    // Deux passes : sans processus, puis (TESTGAME fourni) avec testgame lancé et arrêté au point d'entrée,
    // pour les dialogues qui exigent un processus (régions, surveillance, structure, trace…).
    for (int pass = 0; pass < 2; ++pass) {
    auto* ws = window.findChild<Workspace*>();
    if (pass == 1) {
        const QString game = qEnvironmentVariable("TESTGAME");
        if (game.isEmpty() || !ws) break;
        QString err;
        if (!ws->launch(game, &err)) {
            std::fprintf(stderr, "\nNoms accessibles : lancement de testgame impossible (%s)\n", qPrintable(err));
            return false;
        }
        QElapsedTimer t;
        t.start();
        while (!ws->stopped() && t.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 20);
    }
    QList<QAction*> actions;
    std::function<void(QMenu*)> walk = [&](QMenu* menu) {
        for (QAction* a : menu->actions()) {
            if (a->menu()) walk(a->menu());
            else if (a->isEnabled() && a->text().endsWith(QChar(0x2026))) actions << a;
        }
    };
    for (QAction* a : window.menuBar()->actions())
        if (a->menu()) walk(a->menu());
    for (QAction* a : actions) {
        const QString from = a->text().remove(QLatin1Char('&'));
        QSet<QWidget*> before;
        for (QWidget* w : QApplication::topLevelWidgets())
            if (w->isVisible()) before.insert(w);
        QTimer poll;
        int ticks = 0;
        QObject::connect(&poll, &QTimer::timeout, [&] {
            if (QWidget* modal = QApplication::activeModalWidget()) {
                inspect(modal, from);
                if (auto* d = qobject_cast<QDialog*>(modal)) d->reject();
                else modal->close();
            } else if (++ticks > 50)
                poll.stop();
        });
        poll.start(10);
        a->trigger();
        poll.stop();
        QApplication::processEvents();
        for (QWidget* w : QApplication::topLevelWidgets())
            if (w->isVisible() && !before.contains(w) && w != &window) {
                inspect(w, from);
                w->close();
            }
    }
    if (pass == 1 && ws) {
        // closeProcess détache : testgame est tué d'abord (il tournerait après l'autotest).
        const pid_t pid = static_cast<pid_t>(ws->process().pid());
        ::kill(pid, SIGKILL);
        QElapsedTimer t;
        t.start();
        while (ws->isOpen() && ws->attached() && t.elapsed() < 3000) QApplication::processEvents(QEventLoop::AllEvents, 20);
        ws->closeProcess();
    }
    }
    if (!problems.isEmpty() || audited < 5) {
        std::fprintf(stderr, "\nNoms accessibles : %d dialogue(s) inspecté(s), %lld contrôle(s) sans nom\n", audited, static_cast<long long>(problems.size()));
        for (const QString& p : problems) std::fprintf(stderr, "  %s\n", qPrintable(p));
        return false;
    }
    accessibility::nameControls(&window);
    const QStringList main = accessibility::unnamedControls(&window);
    if (!main.isEmpty()) {
        std::fprintf(stderr, "\nNoms accessibles, fenêtre principale : %lld contrôle(s) sans nom\n", static_cast<long long>(main.size()));
        for (const QString& c : main) std::fprintf(stderr, "  %s\n", qPrintable(c));
        return false;
    }
    std::printf("Noms accessibles : %d dialogues inspectés.\n", audited);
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
        const bool ok = testAppearance(window) && testKeyboardAccess(window) && testTraceDialog() && testAssistantPanel(window) && testAssistantLoop(window) && testAssistantMarkdown() && testDialogNames(window);
        settings.remove();
        // Comme le smoke test ADS, quitter avant la destruction des conteneurs flottants hors écran.
        std::exit(ok ? 0 : 1);
    });
    return app.exec();
}
