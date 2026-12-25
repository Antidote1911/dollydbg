#include "updater.h"
#include "stubform.h"
#include "trainer.hpp"
#include "packer.h"
#include "upx.h"
#include "labtool.h"
#include "mainwindow.h"
#include "assistant.h"
#include "assistanttool.h"
#include "localmodels.h"
#include "localmodelsdialog.h"
#include "cheattable.h"
#include "consoletool.h"
#include "analysistools.h"
#include "analysis.hpp"
#include "debugger.hpp"
#include "debuggerpanels.h"
#include "debugtools.h"
#include "disasmview.h"
#include "modulebar.h"
#include "graphtool.h"
#include <QGraphicsScene>
#include <QPainter>
#include "disasm.hpp"
#include "patchdialog.h"
#include "hextools.h"
#include "callarguments.h"
#include "codetools.h"
#include "decompilertool.h"
#include "quickdecompiler.h"
#include "learneddialog.h"
#include <QPushButton>
#include <QTemporaryDir>
#include <QTimer>
#include <QMessageBox>
#include <QTreeWidget>
#include "hexeditor.h"
#include "valuepreview.h"
#include "stubform.h"
#include "../src/trainer/png.hpp"
#include "luaengine.h"
#include "process.hpp"
#include "sourcelines.hpp"
#include "theme.h"
#include "titlebar.h"
#include "watchexpression.h"
#include "workspace.h"

#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockWidget.h>
#include <DockWidgetTab.h>

#include <QAccessible>
#include <QDir>
#include <QFile>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTextBlock>
#include <QTextBrowser>
#include <QTextCursor>
#include <QTextDocument>
#include <QAction>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QTabBar>
#include <QLineEdit>
#include <QLabel>
#include <vector>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QButtonGroup>
#include <QComboBox>
#include <QCompleter>
#include <QTreeView>
#include <QGraphicsView>
#include <QHeaderView>
#include <QProgressBar>
#include <QScrollArea>
#include <QSpinBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QScopeGuard>
#include <QElapsedTimer>
#include <QTableView>
#include <QTableWidget>
#include <QTreeWidget>
#include <QListView>
#include <QLocalServer>
#include <QLocalSocket>
#include <QPushButton>
#include <QTemporaryDir>
#include <QEventLoop>
#include <QThread>
#include <QTimer>
#include <QSettings>
#include <QScrollBar>
#include <QWheelEvent>
#include <functional>
#include <csignal>
#include <QSet>
#include <QMenu>
#include <QMenuBar>
#include <QFileDialog>
#include "accessibility.h"
#include <QToolButton>

#include <algorithm>
#include <cerrno>
#include <signal.h>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <utility>

static QWidget* assistantPanel();

static bool checkElfModelReply(Assistant* assistant, QWidget* chatPanel, const QString& fileOffset, const QString& sectionOffset)
{
    QEventLoop loop;
    QString response, failure;
    QObject::connect(assistant, &Assistant::textAdded, &loop, [&](const QString& text) { response += text; });
    QObject::connect(assistant, &Assistant::failed, &loop, [&](const QString& message) { failure = message; loop.quit(); });
    QObject::connect(assistant, &Assistant::finished, &loop, &QEventLoop::quit);
    QTimer::singleShot(120000, &loop, &QEventLoop::quit);
    if (assistant->busy()) loop.exec();
    if (assistant->busy() || response.isEmpty() || !failure.isEmpty() || response.contains("<function=") || response.contains("</tool_call>")) {
        std::fprintf(stderr, "Explication ELF inutilisable (en cours %d) : %s\n%s\n",
                     assistant->busy(), qPrintable(failure), qPrintable(response.right(800)));
        return false;
    }
    std::printf("Réponse du modèle : %s\n", qPrintable(response));
    if (!sectionOffset.isEmpty()) {
        auto* input = chatPanel->findChild<QPlainTextEdit*>();
        if (!input) return false;
        response.clear();
        const auto sectionName = assistant->elfInstruction().value("section_name").toString();
        const auto following = assistant->elfInstruction().value("next_linear_instruction").toObject()
                                   .value("instruction").toString().section(' ', 0, 0);
        QString question = "Donne les deux coordonnées de cette instruction au format « Fichier = 0x… » et « Section = 0x… ».";
        if (!sectionName.isEmpty()) question += " Donne aussi le nom ELF exact de la section.";
        if (!following.isEmpty()) question += " Cite le mnémonique de l’instruction suivante dans le fichier.";
        input->setPlainText(question);
        QKeyEvent enter(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
        QApplication::sendEvent(input, &enter);
        if (assistant->busy()) loop.exec();
        std::printf("Coordonnées : %s\n", qPrintable(response));
        const auto plain = response.toLower().remove('*').remove('`');
        auto coordinate = [&](const QString& name) {
            return QRegularExpression(name + "\\s*=\\s*(0x[0-9a-f]+)\\b").match(plain).captured(1);
        };
        if (coordinate("fichier") != fileOffset || coordinate("section") != sectionOffset || !response.contains(sectionName) || !plain.contains(following) ||
            assistant->busy() || !failure.isEmpty()) return false;
    }
    return true;
}

static bool checkObjectSections(QListView* list, QLineEdit* filter, QTreeWidget* code, QPushButton* explain,
                                Assistant* assistant, HexEditor* editor, QFile& file)
{
    const auto savedModel = Assistant::model();
    Assistant::setModel({});
    QList<QJsonObject> selections;
    for (const QString& name : {QStringLiteral("displayAverage(int, int)"), QStringLiteral("main")}) {
        filter->setText(name);
        auto index = list->model()->index(0, 0);
        list->setCurrentIndex(index);
        auto* first = code->topLevelItem(0);
        if (!first) break;
        code->setCurrentItem(first);
        explain->click();
        const auto record = assistant->elfInstruction();
        const auto section = record.value("section_name").toString();
        const auto sectionIndex = record.value("section_index").toInt();
        const auto offset = record.value("file_offset").toString().toULongLong(nullptr, 16);
        const auto raw = QByteArray::fromHex(record.value("bytes").toString().toLatin1());
        const auto displayed = index.data().toString();
        if (record["function"] != name || record["section_offset"] != "0x0" ||
            !section.startsWith(".text.") || !section.contains(name.section('(', 0, 0)) ||
            sectionIndex <= 0 || !displayed.contains(section) || !displayed.contains(QStringLiteral("#%1 ").arg(sectionIndex)) ||
            raw.isEmpty() || !file.seek(offset) || file.read(raw.size()) != raw || !editor->hasSelection() ||
            editor->selectionBegin() != offset || editor->selectionEnd() != offset + uint64_t(raw.size())) break;
        selections << record;
        auto* last = code->topLevelItem(code->topLevelItemCount() - 1);
        code->setCurrentItem(last);
        explain->click();
        if (assistant->elfInstruction().contains("next_linear_instruction")) {
            selections.clear();
            break;
        }
    }
    assistant->clear();
    Assistant::setModel(savedModel);
    return selections.size() == 2 && selections[0]["section_index"] != selections[1]["section_index"] &&
           selections[0]["section_name"] != selections[1]["section_name"] && selections[0]["file_offset"] != selections[1]["file_offset"];
}

static bool checkElfCaptureBytes(Assistant* assistant, const QString& model, const QByteArray& bytes, bool changed)
{
    const auto previousModel = Assistant::model();
    Assistant::setModel(model);
    const auto restoreModel = qScopeGuard([&] { Assistant::setModel(previousModel); });
    QEventLoop loop;
    QString answer, failure;
    QJsonObject observed;
    QObject::connect(assistant, &Assistant::toolCalled, &loop, [&](const QString& name, const QString&, const QString& result) {
        if (name == "elf_instruction") observed = QJsonDocument::fromJson(result.toUtf8()).object();
    });
    QObject::connect(assistant, &Assistant::textAdded, &loop, [&](const QString& text) { answer += text; });
    QObject::connect(assistant, &Assistant::failed, &loop, [&](const QString& error) { failure = error; loop.quit(); });
    QObject::connect(assistant, &Assistant::finished, &loop, &QEventLoop::quit);
    QTimer::singleShot(90000, &loop, &QEventLoop::quit);
    assistant->ask("Quels octets as-tu observés dans la capture et quels octets peux-tu confirmer dans l’éditeur maintenant ? "
                   "Réponds sur deux lignes, « Capture = … » et « Actuels = … ». Utilise « inconnus » pour les octets que tu ne peux pas confirmer.");
    if (assistant->busy()) loop.exec();
    std::printf("Réponse sur la capture %s : %s\n", changed ? "antérieure" : "actualisée", qPrintable(answer));
    const auto lines = answer.toLower().remove('*').remove('`').trimmed().split('\n', Qt::SkipEmptyParts);
    const auto hex = QString::fromLatin1(bytes.toHex(' '));
    const bool recordMatches = changed ? observed.contains("current_bytes") && observed["current_bytes"].isNull() &&
                                          observed["earlier_capture"].toObject()["bytes"] == hex
                                       : observed["bytes"] == hex && observed["unsaved_changes"].toBool();
    return failure.isEmpty() && !assistant->busy() && recordMatches && lines.size() == 2 &&
           lines[0].trimmed() == "capture = " + hex && lines[1].trimmed() == "actuels = " + (changed ? QStringLiteral("inconnus") : hex);
}

static bool testElfPageSelection(QWidget* panel, HexEditor* editor, Assistant* assistant)
{
    auto* list = panel->findChild<QListView*>("elfFunctions");
    auto* filter = panel->findChild<QLineEdit*>("elfFunctionFilter");
    auto* code = panel->findChild<QTreeWidget*>("elfInstructions");
    auto* more = panel->findChild<QPushButton*>("nextElfInstructions");
    auto* previous = panel->findChild<QPushButton*>("previousElfInstructions");
    auto* refresh = panel->findChild<QPushButton*>("refreshElfFunctions");
    auto* locate = panel->findChild<QPushButton*>("locateElfByte");
    auto* status = panel->findChild<QLabel*>("elfExplorerStatus");
    auto* explain = panel->findChild<QPushButton*>("explainElfInstruction");
    if (!more || !previous || !refresh || !locate || !status || !explain || !locate->isEnabled()) return false;
    auto awaitSelection = [&](uint64_t begin, uint64_t end) {
        QElapsedTimer timer;
        timer.start();
        auto matches = [&] {
            const auto* item = code->currentItem();
            return item && item->text(1).toULongLong(nullptr, 16) == begin &&
                editor->hasSelection() && editor->selectionBegin() == begin && editor->selectionEnd() == end;
        };
        while (!matches() && timer.elapsed() < 2000) QApplication::processEvents(QEventLoop::AllEvents, 20);
        if (!matches())
            std::fprintf(stderr, "Sélection ELF attendue [%llu,%llu), obtenue [%llu,%llu), %s, %d lignes, instruction %s\n",
                         qulonglong(begin), qulonglong(end), qulonglong(editor->selectionBegin()), qulonglong(editor->selectionEnd()),
                         qPrintable(list->currentIndex().data().toString()), code->topLevelItemCount(),
                         code->currentItem() ? qPrintable(code->currentItem()->text(1)) : "(aucune)");
        return matches();
    };
    filter->clear();
    const auto functions = list->model()->match(list->model()->index(0, 0), Qt::DisplayRole, QStringLiteral("samples   "), 1, Qt::MatchStartsWith);
    if (functions.isEmpty() || functions.first().row() == 0) return false;
    list->setCurrentIndex(functions.first());
    if (code->topLevelItemCount() != 256 || !previous->isHidden()) return false;
    const uint64_t start = code->topLevelItem(0)->data(0, Qt::UserRole).toULongLong();
    more->click();
    more->click();
    if (code->topLevelItemCount() != 601) return false;
    code->setCurrentItem(code->topLevelItem(580));
    const uint64_t original = editor->selectionBegin();
    if (!editor->hasSelection() || editor->selectionEnd() != original + 1) return false;

    // L'octet sélectionné devient le deuxième octet de la nouvelle instruction.
    QString error;
    auto* doc = editor->document();
    if (!doc->overwrite(original - 1, {0x66}, &error) || code->topLevelItemCount() || locate->isEnabled()) return false;
    refresh->click();
    refresh->click(); // nouvelle actualisation pendant la recherche différée de la troisième page
    if (!awaitSelection(original - 1, original + 1)) return false;
    const auto* selected = code->currentItem();
    const bool restored = selected && selected->text(2) == "66 90" && list->currentIndex().data().toString().startsWith("samples   ") &&
        editor->selectionBegin() == original - 1 && editor->selectionEnd() == original + 1 &&
        editor->selectedBytes() == std::vector<uint8_t>{0x66, 0x90};
    // Deux symboles commencent à zéro dans leur propre section. Le curseur vise la deuxième section,
    // masquée par le filtre, et se trouve dans le second octet d'une instruction de la troisième page.
    filter->setText("first");
    editor->gotoOffset(original);
    locate->click();
    if (!awaitSelection(original - 1, original + 1) || !filter->text().isEmpty() ||
        !list->currentIndex().data().toString().startsWith("samples   ") ||
        code->currentItem()->text(2) != "66 90" || code->topLevelItemCount() > 256) return false;
    const auto* lastPageSelection = code->currentItem();
    const int lastPageSize = code->topLevelItemCount();
    for (int page = 1; page >= 0; --page) {
        if (previous->isHidden() || !more->isHidden()) return false;
        previous->click();
        if (code->currentItem() != lastPageSelection || !awaitSelection(original - 1, original + 1) ||
            code->topLevelItemCount() != lastPageSize + (2 - page) * 256 ||
            code->topLevelItem(0)->data(0, Qt::UserRole).toULongLong() != start + (page ? 257 : 0)) return false;
    }
    if (!previous->isHidden()) return false;
    uint64_t offset = start;
    for (int i = 0; i < code->topLevelItemCount(); ++i) {
        const auto* item = code->topLevelItem(i);
        const auto raw = QByteArray::fromHex(item->text(2).toLatin1());
        if (item->data(0, Qt::UserRole).toULongLong() != offset ||
            doc->read(offset, raw.size()) != std::vector<uint8_t>(raw.begin(), raw.end())) return false;
        offset += raw.size();
    }
    if (offset != start + 602) return false;
    // Changer de fonction efface les pages mémorisées. Revenir au même octet doit relancer la recherche.
    filter->setText("first");
    editor->gotoOffset(original);
    locate->click();
    if (!awaitSelection(original - 1, original + 1) || code->topLevelItemCount() != lastPageSize) return false;
    editor->gotoOffset(start);
    locate->click();
    if (!awaitSelection(start, start + 1) || code->currentItem() != code->topLevelItem(0)) return false;
    // L'en-tête devient illisible pendant une recherche, avant l'affichage de sa page cible.
    editor->gotoOffset(original);
    locate->click();
    if (!doc->overwrite(0, {0}, &error)) return false;
    refresh->click();
    if (list->model()->rowCount() || code->topLevelItemCount() || explain->isEnabled()) return false;
    editor->undo();
    refresh->click();
    if (!awaitSelection(original - 1, original + 1) || code->currentItem()->text(2) != "66 90") return false;
    editor->gotoOffset(start);
    locate->click();
    if (!awaitSelection(start, start + 1)) return false;
    // Le curseur change pendant la recherche différée. L'ancien décalage ne doit plus déplacer la sélection.
    editor->gotoOffset(original);
    locate->click();
    editor->gotoOffset(0);
    QApplication::processEvents(QEventLoop::AllEvents, 50);
    if (editor->cursor() != 0) return false;
    locate->click();
    if (code->currentItem() || explain->isEnabled() || editor->cursor() != 0 ||
        status->text() != QWidget::tr("L’octet %1 est hors des plages de code indexées.").arg("0x0")) return false;
    // Une seconde demande sur une ligne déjà affichée doit restaurer tous ses octets.
    filter->setText("samples");
    editor->gotoOffset(original);
    locate->click();
    if (!awaitSelection(original - 1, original + 1) || filter->text() != "samples") return false;
    editor->gotoOffset(original);
    locate->click();
    if (!awaitSelection(original - 1, original + 1)) return false;
    const auto previousModel = Assistant::model();
    Assistant::setModel({});
    explain->click();
    Assistant::setModel(previousModel);
    const auto capture = assistant->elfInstruction();
    if (capture["file_offset"].toString().toULongLong(nullptr, 16) != original - 1 ||
        capture["bytes"] != "66 90" || capture["function"] != "samples" || capture["section_name"] != ".text.samples" ||
        !capture["unsaved_changes"].toBool()) return false;
    const auto model = qEnvironmentVariable("DOLLYDBG_TEST_ELF_MODEL");
    if (!model.isEmpty() && !checkElfCaptureBytes(assistant, model, QByteArray::fromHex("6690"), false)) return false;
    assistant->clear();
    editor->undo();
    refresh->click();
    if (!restored || doc->dirty() || !awaitSelection(original - 1, original) || editor->selectedBytes() != std::vector<uint8_t>{0x90}) return false;
    std::printf("Sélection ELF, troisième page : octet 0x%llx retrouvé dans 66 90, puis annulation vérifiée.\n",
                static_cast<unsigned long long>(original));
    return true;
}

static bool testStreamedElf(MainWindow& window, Workspace& ws, const QString& fixture)
{
    QTemporaryDir temporary;
    const auto path = temporary.filePath("samples.o");
    if (!temporary.isValid() || !QFile::copy(fixture, path)) return false;
    QFile disk(path);
    if (!disk.open(QIODevice::ReadWrite) || !disk.resize((256LL << 20) + 1)) return false;
    window.openHexFile(path, true);
    auto* hub = HexHub::of(ws);
    auto* editor = hub->active();
    if (!editor || !editor->document()->file() || !editor->document()->file()->streamed()) return false;
    const auto cleanup = qScopeGuard([&] { hub->closeDocument(editor->document(), &window); });
    // Le panneau précédent peut attendre deleteLater ; rechercher dans l'onglet de ce document.
    auto* pane = editor->parentWidget();
    while (pane && !pane->findChild<QTreeWidget*>("elfInstructions")) pane = pane->parentWidget();
    if (!pane) return false;
    auto* filter = pane->findChild<QLineEdit*>("elfFunctionFilter");
    auto* code = pane->findChild<QTreeWidget*>("elfInstructions");
    auto* explain = pane->findChild<QPushButton*>("explainElfInstruction");
    auto* locate = pane->findChild<QPushButton*>("locateElfByte");
    auto* previous = pane->findChild<QPushButton*>("previousElfInstructions");
    if (!filter || !code || !explain || !locate || !previous) return false;
    filter->setText("samples");
    auto* item = code->topLevelItem(1);
    if (!item || item->text(2) != "90") return false;
    code->setCurrentItem(item);
    const auto at = editor->selectionBegin();
    if (!disk.seek(qint64(at)) || disk.write("\x91", 1) != 1 || !disk.flush()) return false;
    QObject observer;
    int captures = 0;
    QJsonObject received;
    QObject::connect(hub, &HexHub::explainElfRequested, &observer, [&](const QJsonObject& record) { ++captures; received = record; });
    const auto savedModel = Assistant::model();
    Assistant::setModel({});
    const auto restoreModel = qScopeGuard([&] { Assistant::setModel(savedModel); });
    explain->click();
    if (captures || !code->currentItem() || code->currentItem()->text(2) != "91" || editor->selectionBegin() != at) return false;
    explain->click();
    if (captures != 1 || received["bytes"] != "91" || !received.contains("current_bytes") || !received["current_bytes"].isNull()) return false;
    // Changer le dernier octet de la page précédente sur disque déplace la limite x86.
    const uint64_t thirdPage = code->topLevelItem(0)->data(0, Qt::UserRole).toULongLong() + 513;
    auto awaitBytes = [&](uint64_t begin, uint64_t end) {
        QElapsedTimer timer;
        timer.start();
        while (timer.elapsed() < 2000) {
            QApplication::processEvents(QEventLoop::AllEvents, 20);
            if (code->currentItem() && code->currentItem()->data(0, Qt::UserRole).toULongLong() == begin &&
                editor->selectionBegin() == begin && editor->selectionEnd() == end) return true;
        }
        return false;
    };
    editor->gotoOffset(thirdPage);
    locate->click();
    if (!awaitBytes(thirdPage, thirdPage + 1) || previous->isHidden() ||
        !disk.seek(qint64(thirdPage - 1)) || disk.write("\x66", 1) != 1 || !disk.flush()) return false;
    previous->click();
    return awaitBytes(thirdPage - 1, thirdPage + 1) && code->currentItem()->text(2) == "66 90" && !ws.isOpen();
}

static bool testOfflineElf(MainWindow& window, const QString& path, const QString& functionName)
{
    auto* ws = window.findChild<Workspace*>();
    if (!ws || ws->isOpen() || path.isEmpty()) return false;
    window.openHexFile(path, true);
    QWidget* panel = window.toolWidget("hexfiles"); // au centre de la page Hexa
    auto* toggle = panel ? panel->findChild<QPushButton*>("openElfExplorer") : nullptr;
    if (!toggle || !toggle->isChecked()) return false;
    auto* filter = panel->findChild<QLineEdit*>("elfFunctionFilter");
    auto* list = panel->findChild<QListView*>("elfFunctions");
    auto* code = panel->findChild<QTreeWidget*>("elfInstructions");
    if (!filter || !list || !code) return false;
    // Un exécutable sans symboles peut toujours fournir des adresses de code dans .eh_frame_hdr.
    const QString label = functionName.isEmpty() ? QWidget::tr("Table de déroulement") : functionName;
    filter->setText("no_such_function_in_fixture");
    if (list->model()->rowCount() || code->topLevelItemCount()) return false;
    filter->setText(label);
    auto selectFunction = [&] {
        const auto hits = list->model()->match(list->model()->index(0, 0), Qt::DisplayRole, label + "   ", 1, Qt::MatchStartsWith);
        if (hits.isEmpty()) return false;
        list->setCurrentIndex(hits.first());
        return true;
    };
    if (!selectFunction()) { qCritical("ELF function not found after filtering"); return false; }
    if (code->topLevelItemCount() < 2) { qCritical("ELF function did not yield instructions"); return false; }
    auto* item = code->topLevelItem(1);
    code->setCurrentItem(item);
    auto* editor = HexHub::of(*ws)->active();
    const auto raw = QByteArray::fromHex(item->text(2).toLatin1());
    const auto off = item->text(1).toULongLong(nullptr, 16);
    QFile file(path);
    if (!editor || !editor->hasSelection() || raw.isEmpty() || item->text(3).isEmpty() || !file.open(QIODevice::ReadOnly) ||
        !file.seek(off) || file.read(raw.size()) != raw || editor->selectionBegin() != off ||
        editor->selectionEnd() != off + uint64_t(raw.size()) || ws->isOpen()) return false;
    if (!file.seek(16)) return false;
    const bool sectionRelative = file.read(2) == QByteArray::fromHex("0100"); // e_type == ET_REL en petit-boutiste
    const QString column = code->headerItem()->text(0);
    if (column != (sectionRelative ? QWidget::tr("Décalage dans la section") : QWidget::tr("Adresse ELF"))) return false;
    auto* explain = panel->findChild<QPushButton*>("explainElfInstruction");
    if (!explain || !explain->isEnabled()) return false;
    const auto savedModel = Assistant::model();
    const auto testModel = qEnvironmentVariable("DOLLYDBG_TEST_ELF_MODEL");
    Assistant::setModel(testModel);
    explain->click();
    auto* chatPanel = assistantPanel();
    auto* assistant = chatPanel ? chatPanel->findChild<Assistant*>() : nullptr;
    if (!assistant || !assistant->offline() || ws->isOpen()) return false;
    if (!testModel.isEmpty() && !checkElfModelReply(assistant, chatPanel, item->text(1), sectionRelative ? item->text(0) : QString{})) return false;
    if (ws->isOpen()) return false;
    Assistant::setModel(savedModel);
    const auto captured = assistant->elfInstruction();
    if (sectionRelative) {
        const auto section = captured.value("section_name").toString();
        const auto id = captured.value("section_index").toInt();
        const auto displayed = list->currentIndex().data().toString();
        if (id <= 0 || !displayed.contains(QStringLiteral("#%1").arg(id)) || !displayed.contains(section)) return false;
        std::printf("Section #%d %s\n", id, qPrintable(section));
    } else if (captured.contains("section_index") || captured.contains("section_offset")) return false;
    if (const auto* next = code->topLevelItem(2); next && next->data(2, Qt::UserRole).toBool()) {
        const auto neighbor = captured["next_linear_instruction"].toObject();
        if (neighbor["instruction"] != next->text(3) || neighbor["bytes"] != next->text(2) ||
            neighbor["file_offset"] != next->text(1) || !file.seek(off + raw.size()) ||
            file.read(QByteArray::fromHex(next->text(2).toLatin1()).size()).toHex(' ') != next->text(2).toLatin1()) return false;
    }
    if (captured["syntax"] != "Intel" || !captured["decoded"].toBool() ||
        captured["bytes"] != item->text(2) || captured["file_offset"] != item->text(1) ||
        captured["instruction"] != item->text(3) || captured[sectionRelative ? "section_offset" : "elf_address"] != item->text(0) ||
        !assistant->callTool("debug_state", {}).startsWith("error:")) return false;
    assistant->clear();
    std::printf("ELF hors ligne : %s, %s %s, offset %s, %s [%s].\n", qPrintable(label), qPrintable(column),
                qPrintable(item->text(0)), qPrintable(item->text(1)), qPrintable(item->text(3)), qPrintable(item->text(2)));
    if (functionName == "takeDamage(Player*, int)") {
        QTreeWidgetItem* single = nullptr;
        for (int i = 0; i < code->topLevelItemCount() && !single; ++i)
            if (code->topLevelItem(i)->text(2).size() == 2) single = code->topLevelItem(i);
        if (!single) return false;
        code->setCurrentItem(single);
        const auto start = single->text(1).toULongLong(nullptr, 16);
        if (!editor->hasSelection() || editor->selectionBegin() != start || editor->selectionEnd() != start + 1) return false;
    }
    auto* refresh = panel->findChild<QPushButton*>("refreshElfFunctions");
    auto* doc = editor->document();
    if (!doc->source().readOnly()) {
        QString error;
        if (functionName == "takeDamage(Player*, int)") {
            // Édition dans le document de test, sans sauvegarde : le modèle doit recevoir le tampon courant.
            code->setCurrentItem(code->topLevelItem(1));
            Assistant::setModel({});
            explain->click();
            Assistant::setModel(savedModel);
            auto* notice = chatPanel->findChild<QLabel*>("ElfCaptureNotice");
            auto* hub = HexHub::of(*ws);
            auto* other = hub->newDocument("autre.bin", QByteArray(1, char(0)));
            if (!notice || !other->overwrite(0, {1}, &error) || !other->history().undo(nullptr) ||
                !hub->closeDocument(other, &window) || !notice->isHidden()) return false;
            hub->showDocument(doc);
            doc->history().markSaved(); // l'enregistrement seul ne change aucun octet
            if (!notice->isHidden() || !code->currentItem() || code->currentItem()->text(2) != captured["bytes"].toString()) return false;
            // Demande ouverte avant l'édition : le relevé de l'ancienne version ne doit plus partir comme relevé actuel.
            Assistant::setModel("modele-de-test");
            assistant->ask("Quels sont les octets actuels ?");
            Assistant::setModel(savedModel);
            if (!assistant->busy()) return false;
            if (!doc->overwrite(off, {0x90}, &error) || !refresh || notice->isHidden() ||
                !assistant->elfInstruction()["source_changed_since_capture"].toBool() ||
                assistant->elfInstruction()["bytes"] != captured["bytes"] || assistant->busy() || code->topLevelItemCount() || explain->isEnabled()) return false;
            const auto older = QJsonDocument::fromJson(assistant->callTool("elf_instruction", {}).toUtf8()).object();
            if (!older.contains("current_bytes") || !older["current_bytes"].isNull() ||
                older["earlier_capture"].toObject()["bytes"] != captured["bytes"]) return false;
            if (!testModel.isEmpty() && !checkElfCaptureBytes(assistant, testModel, raw, true)) return false;
            refresh->click();
            if (!code->currentItem() || code->currentItem()->text(3) != "nop" || !explain->isEnabled() ||
                !editor->hasSelection() || editor->selectionBegin() != off || editor->selectionEnd() != off + 1) return false;
            Assistant::setModel({});
            explain->click();
            Assistant::setModel(savedModel);
            const auto edited = assistant->elfInstruction();
            if (!notice->isHidden() || edited.contains("source_changed_since_capture") ||
                edited["file_offset"].toString().toULongLong(nullptr, 16) != off || edited["bytes"] != "90" ||
                edited["instruction"] != "nop" || !edited["unsaved_changes"].toBool() ||
                !file.seek(off) || file.read(raw.size()) != raw || ws->isOpen()) return false;
            if (!testModel.isEmpty() && !checkElfCaptureBytes(assistant, testModel, QByteArray::fromHex("90"), false)) return false;
            editor->undo();
            refresh->click();
            if (notice->isHidden() || !code->currentItem() || code->currentItem()->text(2) != captured["bytes"].toString() ||
                editor->selectionBegin() != off || editor->selectionEnd() != off + uint64_t(raw.size())) return false;
            assistant->clear();
        }
        if (!code->currentItem()) return false;
        const auto previousFunction = list->currentIndex().data();
        const auto previousOffset = editor->selectionBegin(), previousEnd = editor->selectionEnd();
        const auto previousBytes = editor->selectedBytes();
        if (!refresh || !doc->overwrite(0, {0}, &error) || list->model()->rowCount() || code->topLevelItemCount() || explain->isEnabled()) return false;
        refresh->click();
        if (list->model()->rowCount() || code->topLevelItemCount()) return false;
        editor->undo();
        refresh->click();
        if (!list->model()->rowCount() || code->topLevelItemCount() < 2 || doc->dirty() || ws->isOpen()) return false;
        if (!code->currentItem() || list->currentIndex().data() != previousFunction || editor->selectionBegin() != previousOffset ||
            editor->selectionEnd() != previousEnd || editor->selectedBytes() != previousBytes) {
            qCritical("La sélection ELF a été perdue après l’annulation de la modification de l’en-tête.");
            return false;
        }
    }
    if (qEnvironmentVariableIsSet("DOLLYDBG_TEST_ELF_SECTIONS") &&
        (!checkObjectSections(list, filter, code, explain, assistant, editor, file) || ws->isOpen())) return false;
    if (qEnvironmentVariableIsSet("DOLLYDBG_TEST_ELF_PAGES") && !testElfPageSelection(panel, editor, assistant)) return false;
    if (functionName == "takeDamage(Player*, int)") {
        code->setCurrentItem(code->topLevelItem(1));
        Assistant::setModel({});
        explain->click();
        Assistant::setModel(savedModel);
    }
    toggle->click();
    if (!HexHub::of(*ws)->closeDocument(doc, &window)) return false;
    if (functionName == "takeDamage(Player*, int)") {
        if (!assistant->offline() || !assistant->elfInstruction()["source_changed_since_capture"].toBool()) return false;
        assistant->clear();
    }
    return !qEnvironmentVariableIsSet("DOLLYDBG_TEST_ELF_PAGES") || testStreamedElf(window, *ws, path);
}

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

// Barre de titre de DollyDbg (comme Imagine) : fenêtre sans cadre, menus dans la barre, titre au centre,
// trois boutons de fenêtre ; le bouton du milieu passe à « Restaurer » quand la fenêtre est agrandie.
static bool testTitleBar(MainWindow& window)
{
    TitleBar* bar = window.titleBar();
    const auto buttons = bar ? bar->findChildren<CaptionButton*>() : QList<CaptionButton*>{};
    if (!bar || !(window.windowFlags() & Qt::FramelessWindowHint) || window.menuWidget() != bar ||
        !bar->isAncestorOf(window.menuBar()) || window.menuBar()->actions().size() < 5 || buttons.size() != 3) {
        qCritical("Title bar: missing, not the menu widget, or without its menus and buttons");
        return false;
    }
    if (!window.windowTitle().startsWith(QStringLiteral("DollyDbg")) || bar->shownTitle() != window.windowTitle()) {
        qCritical() << "Title bar text:" << bar->shownTitle() << window.windowTitle();
        return false;
    }
    // Icône de la fenêtre (et de « À propos ») : le logo du dépôt, carré sombre arrondi, pas l'icône « bug »
    const QImage logo = window.windowIcon().pixmap(64, 64).toImage();
    if (logo.isNull() || logo.pixelColor(6, 32) != QColor(0x1c, 0x1c, 0x1f)) {
        qCritical() << "Window icon is not the DollyDbg logo:" << (logo.isNull() ? QColor() : logo.pixelColor(6, 32));
        return false;
    }
    CaptionButton* maximize = nullptr;
    for (CaptionButton* b : buttons)
        if (b->kind() == CaptionButton::Maximize) maximize = b;
    const QRect before = window.geometry();
    window.showMaximized();
    QApplication::processEvents();
    const bool restored = maximize && maximize->restore();
    window.showNormal();
    window.setGeometry(before);
    QApplication::processEvents();
    if (!restored || maximize->restore()) {
        qCritical("Title bar: the maximize button did not follow the window state");
        return false;
    }
    return true;
}

// Outil principal au centre de chaque page (comme l'échiquier d'Hydra64) : visible dans la zone centrale,
// son panneau fermé ; il retrouve son panneau sur les autres pages.
static bool testCenterTools(MainWindow& window)
{
    // Un panneau qui n'est pas l'onglet courant de sa zone est retiré de l'arbre des widgets par ADS :
    // il se cherche dans le gestionnaire.
    auto* manager = window.findChild<ads::CDockManager*>();
    auto* center = manager ? manager->findDockWidget("center") : nullptr;
    auto* pages = window.findChild<QWidget*>("PageBar");
    auto* button = pages ? pages->findChild<QToolButton*>() : nullptr;
    auto* group = button ? button->group() : nullptr;
    if (!center || !group) return false;
    for (int round = 0; round < 2; ++round) // second tour : dispositions enregistrées, restaurées
        for (int p = 0; p < MainWindow::PageCount; ++p) {
            group->button(p)->click();
            QApplication::processEvents();
            const QString id = MainWindow::centerTool(MainWindow::Page(p));
            QWidget* content = window.toolWidget(id);
            auto* panel = manager->findDockWidget(id);
            if (const QByteArray dir = qgetenv("DOLLYDBG_GRAB"); !dir.isEmpty() && round == 1) {
                QEventLoop wait; // proportions posées après la disposition
                QTimer::singleShot(50, &wait, &QEventLoop::quit);
                wait.exec();
                window.grab().save(QString::fromLocal8Bit(dir) + QStringLiteral("/page%1.png").arg(p));
            }
            if (!content || !panel || !center->isAncestorOf(content) || !content->isVisible() || !panel->isClosed()) {
                qCritical("Page %d: %s is not in the centre", p, qPrintable(id));
                return false;
            }
        }
    // Page Analyse : le CPU est un panneau ouvert à côté du graphe.
    group->button(MainWindow::PageAnalysis)->click();
    QApplication::processEvents();
    auto* cpu = manager->findDockWidget("cpu");
    if (!cpu || cpu->isClosed() || !cpu->isAncestorOf(window.toolWidget("cpu")) || !window.toolWidget("cpu")->isVisible()) {
        qCritical("CPU panel missing on the Analysis page");
        return false;
    }
    group->button(MainWindow::PageDebug)->click();
    QApplication::processEvents();
    return true;
}

// Ctrl+Tab quitte le centre de la page Débogage pour un autre panneau, Ctrl+Maj+Tab y revient sur 'start'.
static bool checkPanelCycle(QWidget* cpuPanel, QWidget* start)
{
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
    if (!start || !start->isVisible()) {
        std::fprintf(stderr, "\nCPU control missing or hidden\n");
        return false;
    }
    start->setFocus();
    cycle(false);
    QWidget* next = QApplication::focusWidget();
    if (!next || cpuPanel->isAncestorOf(next) || !(next->focusPolicy() & Qt::TabFocus)) {
        std::fprintf(stderr, "\nCtrl+Tab did not focus a control in another panel (%s, window active: %d)\n",
                     next ? next->metaObject()->className() : "no focus", start->isActiveWindow());
        return false;
    }
    cycle(true);
    if (QApplication::focusWidget() != start) {
        std::fprintf(stderr, "\nCtrl+Shift+Tab did not return to the CPU panel\n");
        return false;
    }
    return true;
}

static void sendPanelKey(QWidget* target, Qt::Key key, Qt::KeyboardModifiers modifiers = Qt::NoModifier)
{
    QKeyEvent press(QEvent::KeyPress, key, modifiers), release(QEvent::KeyRelease, key, modifiers);
    QApplication::sendEvent(target, &press);
    QApplication::sendEvent(target, &release);
    QApplication::processEvents();
}

static bool testKeyboardAccess(MainWindow& window)
{
    // Aucun programme : le centre montre l'accueil (la vue du code est vérifiée par testDebugPage).
    QWidget* cpuPanel = window.toolWidget("cpu"); // au centre de la page Débogage
    if (!cpuPanel || !checkPanelCycle(cpuPanel, cpuPanel->findChild<QPushButton*>("welcomeLaunch"))) return false;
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
    auto* area = search->dockAreaWidget();
    if (!area || area->openedDockWidgets().size() < 2) return false;
    area->setCurrentDockWidget(search);
    auto* first = edits.first();
    first->setFocus();
    sendPanelKey(first, Qt::Key_PageDown, Qt::AltModifier);
    if (area->currentDockWidget() == search || !area->currentDockWidget()->isAncestorOf(QApplication::focusWidget())) {
        qCritical("Alt+PageDown did not focus the next open tab");
        return false;
    }
    sendPanelKey(QApplication::focusWidget(), Qt::Key_PageUp, Qt::AltModifier);
    if (area->currentDockWidget() != search || QApplication::focusWidget() != first) {
        qCritical("Alt+PageUp did not restore the previous tab and field");
        return false;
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

static QWidget* assistantPanel()
{
    // Un panneau fermé peut être hors de la fenêtre principale.
    for (QWidget* w : QApplication::allWidgets())
        if (w->objectName() == "AssistantTool") return w;
    return nullptr;
}

// Fenêtre Serveur… : adresses déjà choisies en tête, services en ligne proposés, et la clé qui suit l'adresse choisie.
static bool testServerDialog()
{
    auto* panel = assistantPanel();
    auto* button = panel ? panel->findChild<QToolButton*>("AssistantServer") : nullptr;
    if (!button) return false;
    const QString saved = Assistant::serverUrl();
    const auto restore = qScopeGuard([&] {
        Assistant::setServerUrl(saved);
        Assistant::setApiKey(QString(), "https://openrouter.ai/api");
    });
    Assistant::rememberServer("http://10.0.0.5:8080");
    Assistant::rememberServer("unix:/run/llm.sock");
    Assistant::rememberServer("http://10.0.0.5:8080"); // de nouveau : remonte en tête, sans doublon
    const QStringList known = Assistant::knownServers();
    if (known.value(0) != "http://10.0.0.5:8080" || known.value(1) != "unix:/run/llm.sock" || known.count("http://10.0.0.5:8080") != 1 ||
        !known.contains("https://openrouter.ai/api")) {
        qCritical() << "Known servers:" << known;
        return false;
    }
    Assistant::setServerUrl("unix:/run/llm.sock");
    Assistant::setApiKey("sk-or-essai", "https://openrouter.ai/api");
    bool ok = false;
    QTimer::singleShot(0, [&] {
        auto* dialog = QApplication::activeModalWidget();
        auto* url = dialog ? dialog->findChild<QComboBox*>() : nullptr;
        QLineEdit* key = nullptr;
        if (dialog)
            for (auto* e : dialog->findChildren<QLineEdit*>())
                if (e->echoMode() == QLineEdit::Password) key = e;
        if (url && key) {
            const bool localFirst = url->currentText() == "unix:/run/llm.sock" && key->text().isEmpty();
            url->setCurrentIndex(url->findText("https://openrouter.ai/api"));
            const bool keyFollows = key->text() == "sk-or-essai";
            url->setCurrentIndex(url->findText("unix:/run/llm.sock"));
            ok = localFirst && keyFollows && key->text().isEmpty();
        }
        if (dialog) dialog->close();
    });
    button->click();
    if (!ok) qCritical("Server dialog: addresses or key not offered");
    return ok;
}

// Modèles gratuits : conseils selon la machine, fenêtre, refus clair quand rien n'est installé. Sans réseau.
// $DOLLYDBG_TEST_LOCAL_MODEL (identifiant du catalogue) : essai réel dans $DOLLYDBG_MODELS_DIR, avec téléchargement
// interrompu puis repris, question au modèle et suppression du serveur.
static bool testLocalModels()
{
    auto fail = [](const QString& why) {
        std::fprintf(stderr, "Local models: %s\n", qPrintable(why));
        return false;
    };
    auto* panel = assistantPanel();
    auto* button = panel ? panel->findChild<QToolButton*>("AssistantLocalModels") : nullptr;
    auto* assistant = panel ? panel->findChild<Assistant*>() : nullptr;
    if (!button || !assistant) return fail("no button");
    using LM = LocalModels;
    auto best = [](double ram, double gpu, LM::Engine engine = LM::Engine::Vulkan) {
        const auto* model = LM::recommended({ram, gpu, "test", false}, engine);
        return model ? model->id : QString();
    };
    if (best(64, 17) != "qwen4-35b" || best(32, 8.5) != "qwen4-35b" || best(16, 8.5) != "qwen4-35b-compact" || best(16, 0) != "ornith-1.5-9b" ||
        best(64, 17, LM::Engine::Cpu) != "minicpm5-15b" || !best(8, 0).isEmpty())
        return fail(QStringList{best(64, 17), best(32, 8.5), best(16, 8.5), best(16, 0), best(64, 17, LM::Engine::Cpu), best(8, 0)}.join(' '));
    QStringList ids;
    for (const auto& model : LM::catalog()) {
        ids << model.id;
        for (const auto& file : model.files)
            if (file.sha256.size() != 64 || file.size <= 0 || !file.url.startsWith("https://") || file.url.contains("/main/")) return fail(file.url);
    }
    if (ids.removeDuplicates()) return fail("duplicate id");

    const QString savedUrl = Assistant::serverUrl(), savedModel = Assistant::model();
    const QByteArray savedDir = qgetenv("DOLLYDBG_MODELS_DIR");
    const bool hadDir = qEnvironmentVariableIsSet("DOLLYDBG_MODELS_DIR");
    QTemporaryDir empty;
    const QString live = qEnvironmentVariable("DOLLYDBG_TEST_LOCAL_MODEL");
    if (live.isEmpty()) qputenv("DOLLYDBG_MODELS_DIR", empty.path().toLocal8Bit());
    const auto restore = qScopeGuard([&] {
        LM::instance().stopServer();
        Assistant::setServerUrl(savedUrl);
        Assistant::setModel(savedModel);
        if (hadDir) qputenv("DOLLYDBG_MODELS_DIR", savedDir);
        else qunsetenv("DOLLYDBG_MODELS_DIR");
    });
    button->click();
    auto* dialog = panel->findChild<LocalModelsDialog*>();
    if (!dialog) return fail("no dialog");
    const auto closeDialog = qScopeGuard([&] { delete dialog; });
    for (const QString& id : std::as_const(ids))
        if (!dialog->findChild<QPushButton*>("LocalModel_" + id)) return fail("no button for " + id);
    if (const QString grab = qEnvironmentVariable("DOLLYDBG_GRAB"); !grab.isEmpty()) dialog->grab().save(grab + "/modeles.png");

    // Question au modèle choisi : la réponse, ou l'erreur précédée de « ! ».
    auto ask = [&](const QString& question) {
        QString answer;
        QEventLoop loop;
        QObject::connect(assistant, &Assistant::textAdded, &loop, [&](const QString& t) { answer += t; });
        QObject::connect(assistant, &Assistant::finished, &loop, &QEventLoop::quit);
        QObject::connect(assistant, &Assistant::failed, &loop, [&](const QString& e) { answer = "!" + e; loop.quit(); });
        assistant->ask(question);
        if (assistant->busy()) loop.exec();
        return answer;
    };
    Assistant::setServerUrl(LM::address());
    Assistant::setModel(live.isEmpty() ? ids.first() : live);
    const auto savedEngine = LM::engine();
    if (qEnvironmentVariable("DOLLYDBG_TEST_ENGINE") == "cuda") LM::setEngine(LM::Engine::Cuda);
    const auto restoreEngine = qScopeGuard([&] { LM::setEngine(savedEngine); });
    if (Assistant::onlineServer()) return fail("seen as online");
    if (live.isEmpty()) {
        const QString answer = ask("test");
        return answer.startsWith('!') && !assistant->busy() ? true : fail("missing model: " + answer);
    }

    auto& models = LM::instance();
    auto* install = dialog->findChild<QPushButton*>("LocalModel_" + live);
    // Vrai à la fin de l'installation ; l'interrompt après 'stopAfter' octets du modèle.
    auto run = [&](qint64 stopAfter, qint64* firstSeen) {
        QEventLoop loop;
        QString error;
        bool done = false;
        QObject::connect(&models, &LM::progressed, &loop, [&](const QString&, qint64 got, qint64 total) {
            if (total < 1'000'000'000) return;
            if (firstSeen && *firstSeen < 0) *firstSeen = got;
            if (stopAfter > 0 && got > std::exchange(stopAfter, got > stopAfter ? 0 : stopAfter)) // une seule fois
                QMetaObject::invokeMethod(&models, &LM::cancelInstall, Qt::QueuedConnection);
        });
        QObject::connect(&models, &LM::installFinished, &loop, [&] { done = true; loop.quit(); });
        QObject::connect(&models, &LM::installFailed, &loop, [&](const QString& e) { error = e; loop.quit(); });
        install->click();
        if (!models.installing().isEmpty()) loop.exec();
        if (!error.isEmpty()) std::fprintf(stderr, "Local models: %s\n", qPrintable(error));
        return done;
    };
    if (!LM::installed(*LM::find(live))) {
        if (run(500'000'000, nullptr)) return fail("not interrupted");
        qint64 resumedAt = -1;
        if (!run(0, &resumedAt)) return fail("install");
        if (resumedAt < 500'000'000) return fail(QString("restarted from %1").arg(resumedAt));
    }
    if (!LM::selected() || Assistant::model() != live) return fail("not selected after install");
    const QString answer = ask("Réponds seulement par le résultat : 0x10 + 1 en décimal ?");
    std::printf("\nLocal model answer: %s\n", qPrintable(answer));
    if (!answer.contains("17")) return fail(answer);
    models.stopServer();
    return ask("Réponds seulement par le résultat : 2 + 2 ?").contains('4') ? true : fail("no restart");
}

// $DOLLYDBG_GRAB : dossier où enregistrer une image du panneau.
static bool testAssistantPanel(MainWindow& window)
{
    auto* panel = assistantPanel();
    if (!panel || !panel->findChild<QComboBox*>() || !panel->findChild<QPlainTextEdit*>() || panel->findChildren<QTextBrowser*>().size() != 2) {
        std::fprintf(stderr, "\nAssistant panel missing or incomplete (panel %d, combo %d, text areas %d)\n", panel != nullptr,
                     panel && panel->findChild<QComboBox*>(), panel ? int(panel->findChildren<QPlainTextEdit*>().size()) : 0);
        return false;
    }
    auto* assistant = panel->findChild<Assistant*>();
    auto* detail = panel->findChild<QTextBrowser*>("AssistantToolResult");
    auto* chat = panel->findChild<QTextBrowser*>("AssistantConversation");
    if (!assistant || !detail || !detail->isHidden() || !chat) return false;
    // Réflexion : une puce repliée (think:0), dépliée dans la conversation pendant qu'elle s'écrit, close par l'appel d'outil.
    emit assistant->thinking("Le masque dépend ");
    emit chat->anchorClicked(QUrl("think:0"));
    emit assistant->thinking("de la position.");
    if (!chat->toPlainText().contains(QStringLiteral("▾ ")) || !chat->toPlainText().contains(QStringLiteral("Le masque dépend de la position."))) {
        std::fprintf(stderr, "\nAssistant panel: live reasoning not unfolded: '%s'\n", qPrintable(chat->toPlainText().right(200)));
        return false;
    }
    emit chat->anchorClicked(QUrl("think:0"));
    if (chat->toPlainText().contains(QStringLiteral("Le masque dépend")) || !chat->toPlainText().contains(QStringLiteral("▸ "))) {
        std::fprintf(stderr, "\nAssistant panel: reasoning not folded back: '%s'\n", qPrintable(chat->toPlainText().right(200)));
        return false;
    }
    emit chat->anchorClicked(QUrl("think:0")); // de nouveau dépliée : le texte suivant ne doit pas hériter de son retrait
    const QString result = QStringLiteral("401ABC  mov eax, [rax]\n401ABE  ret");
    emit assistant->toolCalled("disassemble", "{}", result);
    emit chat->anchorClicked(QUrl("result:1"));
    if (detail->isHidden() || detail->toPlainText() != result || !detail->document()->begin().begin().fragment().charFormat().isAnchor()) {
        std::fprintf(stderr, "\nAssistant panel: tool result (hidden %d) '%s'\n", detail->isHidden(), qPrintable(detail->toPlainText()));
        return false;
    }
    {
        // Ligne de l'outil : sans le retrait de la réflexion dépliée au-dessus, et surlignée tant que son résultat est affiché.
        const QTextCursor tool = chat->document()->find(QStringLiteral("disassemble"));
        if (tool.isNull() || tool.block().blockFormat().leftMargin() != 0 || tool.charFormat().background().style() == Qt::NoBrush) {
            std::fprintf(stderr, "\nAssistant panel: tool line indented or open result not marked\n");
            return false;
        }
    }
    emit assistant->textAdded("Instruction `0x401ABC`.");
    emit assistant->finished();
    auto citation = chat->document()->find("0x401ABC");
    if (citation.isNull() || !citation.charFormat().anchorHref().startsWith("cpu:")) return false;
    // Serveur local (réglage par défaut des tests) : l'accueil dit que rien ne part ailleurs.
    if (!chat->toPlainText().contains(QStringLiteral("rien n'est envoyé ailleurs")) && !chat->toPlainText().contains("nothing is sent elsewhere")) {
        std::fprintf(stderr, "\nAssistant panel: local notice missing\n");
        return false;
    }
    // Liste des modèles d'un service en ligne : récents en tête, puis un titre par fournisseur, recherche par fragment.
    {
        auto* combo = panel->findChild<QComboBox*>();
        const QString before = Assistant::model();
        QStringList names;
        for (const char* provider : {"openai", "anthropic", "z-ai", "deepseek"})
            for (int i = 0; i < 6; ++i) names << QStringLiteral("%1/modele-%2").arg(QLatin1String(provider)).arg(5 - i);
        names << QStringLiteral("anthropic/claude-sonnet-5.5");
        QSettings().setValue("assistant/recentModels", QStringList{"z-ai/modele-3", "absent/ailleurs"});
        Assistant::setModel("anthropic/claude-sonnet-5.5");
        emit assistant->modelsListed(names);
        QStringList shown, headers;
        for (int i = 0; i < combo->count(); ++i) {
            if (combo->itemData(i).toString().isEmpty()) headers << combo->itemText(i);
            else shown << combo->itemData(i).toString();
        }
        const bool grouped = headers.size() == 5 && headers.first() == QObject::tr("Récents") && shown.first() == "z-ai/modele-3" &&
                             headers.at(1).startsWith("anthropic") && shown.at(1) == "anthropic/claude-sonnet-5.5" &&
                             shown.at(2) == "anthropic/modele-0" && headers.last().startsWith("z-ai") && !shown.contains("absent/ailleurs") &&
                             combo->currentText() == "anthropic/claude-sonnet-5.5";
        auto* finder = combo->lineEdit()->completer();
        finder->setCompletionPrefix("SONNET");
        const bool found = finder->completionCount() == 1 && finder->currentCompletion() == "anthropic/claude-sonnet-5.5";
        // Choisir un modèle : il devient celui de l'assistant et passe en tête des récents.
        const int deep = combo->findData("deepseek/modele-2");
        emit combo->activated(deep);
        const bool chosen = Assistant::model() == "deepseek/modele-2" &&
                            QSettings().value("assistant/recentModels").toStringList().value(0) == "deepseek/modele-2";
        // Un titre de fournisseur ne se choisit pas.
        emit combo->activated(combo->findText(headers.at(1)));
        const bool headerIgnored = Assistant::model() == "deepseek/modele-2";
        QSettings().remove("assistant/recentModels");
        Assistant::setModel(before);
        if (!grouped || !found || !chosen || !headerIgnored) {
            std::fprintf(stderr, "\nAssistant panel: model list (grouped %d, search %d, chosen %d, header %d): %s | %s\n", grouped, found, chosen,
                         headerIgnored, qPrintable(headers.join(", ")), qPrintable(shown.mid(0, 4).join(", ")));
            return false;
        }
    }
    {
        // Allers-retours d'outils : automatiques (16 en local) tant que rien n'est réglé, sinon la valeur choisie.
        const int before = Assistant::maxRoundsSetting();
        Assistant::setMaxRoundsSetting(0);
        const bool automatic = Assistant::maxRounds() == 16;
        Assistant::setMaxRoundsSetting(40);
        const bool chosen = Assistant::maxRounds() == 40;
        Assistant::setMaxRoundsSetting(before);
        if (!automatic || !chosen) {
            std::fprintf(stderr, "\nAssistant: tool round limit (automatic %d, chosen %d)\n", automatic, chosen);
            return false;
        }
    }
    if (!panel->findChild<QToolButton*>("AssistantObservationLog")) {
        std::fprintf(stderr, "\nAssistant panel: observation log button missing\n");
        return false;
    }
    // Dossier de travail : rangée visible une fois ouvert ; l'autorisation d'écrire tombe quand le dossier change ou se ferme.
    {
        QTemporaryDir one, two;
        auto* row = panel->findChild<QWidget*>("AssistantFolderRow");
        auto* writes = panel->findChild<QCheckBox*>("AssistantFolderWrites");
        auto* undo = panel->findChild<QToolButton*>("AssistantFolderUndo");
        auto* close = panel->findChild<QToolButton*>("AssistantFolderClose");
        bool ok = row && writes && undo && close && row->isHidden() && assistant->openFolder(one.path()).isEmpty() && !row->isHidden() &&
                  !writes->isChecked() && !undo->isEnabled();
        if (ok) writes->click();
        ok = ok && assistant->folderWritesAllowed() && assistant->openFolder(two.path()).isEmpty() && !writes->isChecked() &&
             !assistant->folderWritesAllowed();
        if (ok) writes->click();
        ok = ok && assistant->folderWritesAllowed();
        if (ok) close->click();
        if (!ok || !row->isHidden() || writes->isChecked() || assistant->folderWritesAllowed()) {
            std::fprintf(stderr, "\nAssistant panel: working folder row or write permission incorrect\n");
            return false;
        }
    }
    // Coût de la conversation : affiché à côté de l'état.
    emit assistant->usageReported(0.4213, 12000);
    QLabel* costLabel = nullptr;
    for (auto* l : panel->findChildren<QLabel*>())
        if (l->property("assistantCost").toBool()) costLabel = l;
    if (!costLabel || (!costLabel->text().contains("0,42") && !costLabel->text().contains("0.42"))) {
        std::fprintf(stderr, "\nAssistant panel: cost '%s'\n", costLabel ? qPrintable(costLabel->text()) : "missing");
        return false;
    }
    // Copier : toute la conversation, avec le contenu du résultat d'outil (replié en lien dans le panneau).
    auto* copy = panel->findChild<QToolButton*>("AssistantCopy");
    if (!copy) return false;
    copy->click();
    const QString copied = QGuiApplication::clipboard()->text();
    if (!copied.contains("→ disassemble") || !copied.contains("401ABE  ret") || !copied.contains("Instruction 0x401ABC.") ||
        !copied.contains("Le masque dépend de la position.") || copied.indexOf("Le masque") > copied.indexOf("→ disassemble")) {
        std::fprintf(stderr, "\nAssistant panel: copied conversation incomplete:\n%s\n", qPrintable(copied));
        return false;
    }
    // Relecture : le premier jet reste affiché, mis en forme, au-dessus de la réponse vérifiée.
    emit assistant->textAdded("Premier jet **détaillé** : table de 15 enregistrements.");
    emit assistant->revising();
    emit assistant->textAdded("Réponse vérifiée.");
    emit assistant->finished();
    const QString shown = chat->toPlainText();
    const auto draft = shown.indexOf("Premier jet détaillé : table de 15 enregistrements."), checked = shown.indexOf("Réponse vérifiée.");
    if (draft < 0 || checked < draft || shown.contains("**")) {
        std::fprintf(stderr, "\nAssistant panel: draft not kept above the checked answer:\n%s\n", qPrintable(shown.right(400)));
        return false;
    }
    emit chat->anchorClicked(QUrl("result:1"));
    if (!detail->isHidden()) return false;
    const QString inlineChain = QStringLiteral("Source chain (innermost first):\ninner at test.cpp:3\nouter at test.cpp:8");
    emit assistant->toolCalled("source_location", "{}", inlineChain);
    if (detail->isHidden() || detail->toPlainText() != inlineChain) return false;
    emit chat->anchorClicked(QUrl("result:2"));
    if (!detail->isHidden()) return false;
    const QByteArray dir = qgetenv("DOLLYDBG_GRAB");
    if (!dir.isEmpty()) {
        if (auto* ws = window.findChild<Workspace*>()) emit ws->toolRequested("assistant");
        QApplication::processEvents();
        panel->grab().save(QString::fromLocal8Bit(dir) + "/assistant.png");
        window.grab().save(QString::fromLocal8Bit(dir) + "/window.png");
    }
    return true;
}

static bool testRestoreAction(Workspace& ws, const std::function<void(const QJsonObject&)>& queueReply)
{
    const auto target = ws.resolve("tally");
    if (!target) return false;
    auto until = [](const auto& ready, int timeout = 5000) {
        QElapsedTimer timer;
        timer.start();
        while (!ready() && timer.elapsed() < timeout) QApplication::processEvents(QEventLoop::AllEvents, 25);
        return ready();
    };
    auto* debugger = ws.debugger();
    debugger->runTo(*target);
    if (!until([&] { const auto hit = debugger->lastStop(); return ws.stopped() && hit && hit->address == *target; })) return false;
    const auto stop = debugger->lastStop();
    const auto original = cm::disassembleOne(ws.process(), *target);
    if (!original || original->mnemonic == "db") return false;
    const std::vector<uint8_t> edited(original->bytes.size(), 0x90);
    if (original->bytes == edited) return false;
    QString error;
    auto edit = [&](const std::vector<uint8_t>& bytes) {
        if (!writeCodePatch(ws.process(), *ws.patches(), *target, bytes, &error)) return false;
        ws.notifyPatchesChanged();
        return true;
    };
    auto matches = [&](const std::vector<uint8_t>& bytes) {
        std::vector<uint8_t> observed(bytes.size());
        return ws.process().readExact(*target, observed.data(), observed.size()) && observed == bytes;
    };
    Assistant agent(ws);
    agent.setActionsAllowed(true); // une restauration demande tout de même la confirmation du panneau
    QString prompt, failure, result, reply;
    bool ended = false;
    QObject::connect(&agent, &Assistant::actionRequested, [&](const QString& text) { prompt = text; });
    QObject::connect(&agent, &Assistant::finished, [&] { ended = true; });
    QObject::connect(&agent, &Assistant::failed, [&](const QString& message) { failure = message; ended = true; });
    QObject::connect(&agent, &Assistant::revising, [&] { reply.clear(); });
    QObject::connect(&agent, &Assistant::textAdded, [&](const QString& text) { reply += text; });
    QObject::connect(&agent, &Assistant::toolCalled, [&](const QString& name, const QString&, const QString& text) {
        if (name == "restore_current_instruction") result = text;
    });
    const QString question = QStringLiteral("Restaure l’instruction d’origine à l’arrêt actuel et laisse le programme en pause. "
                                            "Donne seulement trois lignes : Adresse, Avant et Après, avec les octets en hexadécimal séparés par des espaces.");
    auto ask = [&](const QJsonObject& args = {}) {
        agent.clear();
        prompt.clear();
        failure.clear();
        result.clear();
        reply.clear();
        ended = false;
        queueReply(args);
        agent.ask(question);
    };
    const int breakpoint = debugger->addBreakpoint(*target, cm::WatchKind::Execute, 1, false, nullptr);
    if (!breakpoint) return false;
    if (original->bytes.size() > 1) {
        if (!edit({0x90})) return false;
        ask();
        if (!until([&] { return ended; }) || !prompt.isEmpty() || !result.startsWith("error: no manual edit") ||
            !ws.patches()->count(*target) || !ws.restorePatch(*target, &error) || !matches(original->bytes)) return false;
    }
    if (!edit(edited)) return false;
    ask({{"address", "main"}});
    if (!until([&] { return ended; }) || !prompt.isEmpty() || !result.startsWith("error:") || !matches(edited)) return false;
    ask();
    if (!until([&] { return !prompt.isEmpty(); }) || !matches(edited)) return false;
    const auto refusedRequest = agent.pendingConfirmation();
    agent.answerAction(false);
    if (!until([&] { return ended; }) || !result.startsWith("refused") || !matches(edited) || !ws.patches()->count(*target)) return false;
    ask();
    if (!until([&] { return !prompt.isEmpty(); })) return false;
    const auto currentRequest = agent.pendingConfirmation();
    agent.answerAction(true, refusedRequest);
    if (!currentRequest || currentRequest == refusedRequest || currentRequest != agent.pendingConfirmation() || !matches(edited)) return false;
    auto changed = edited;
    changed.front() = 0x91; // autre édition manuelle après l'ouverture de la confirmation
    if (!edit(changed)) return false;
    agent.answerAction(true);
    if (!until([&] { return ended; }) || failure.isEmpty() || !result.startsWith("cancelled:") || !matches(changed)) return false;
    const auto realModel = qEnvironmentVariable("DOLLYDBG_TEST_RESTORE_MODEL");
    const auto server = Assistant::serverUrl(), model = Assistant::model();
    if (!realModel.isEmpty()) {
        agent.setActionsAllowed(false);
        Assistant::setServerUrl("http://127.0.0.1:11434");
        Assistant::setModel(realModel);
    }
    ask();
    const auto originalHex = QByteArray(reinterpret_cast<const char*>(original->bytes.data()), original->bytes.size()).toHex(' ');
    const bool shown = until([&] { return !prompt.isEmpty() || ended; }, realModel.isEmpty() ? 5000 : 90000) &&
                       prompt.contains(QString::number(*target, 16), Qt::CaseInsensitive) && prompt.contains(originalHex) &&
                       prompt.contains(QString::fromStdString(original->text())) && matches(changed);
    if (shown) agent.answerAction(true);
    const bool verified = shown && until([&] { return ended; }, realModel.isEmpty() ? 5000 : 90000) && failure.isEmpty() &&
                          result.startsWith("original instruction restored and verified") && matches(original->bytes) &&
                          !ws.patches()->count(*target) && ws.stopped() && debugger->lastStop()->sequence == stop->sequence &&
                          debugger->breakpointAt(*target) == breakpoint && debugger->removeBreakpoint(breakpoint) && matches(original->bytes) &&
                          agent.callTool("debug_state", {}).contains("[" + originalHex + "]");
    Assistant::setServerUrl(server);
    Assistant::setModel(model);
    // La restauration garde le patch, désactivé, dans la liste : oublié ici pour ne pas le retrouver dans la session.
    const auto kept = std::find_if(ws.savedPatches().cbegin(), ws.savedPatches().cend(), [&](const Workspace::SavedPatch& p) {
        return ws.resolve(p.address) == target && p.patched == QByteArray(reinterpret_cast<const char*>(changed.data()), changed.size());
    });
    if (verified && kept == ws.savedPatches().cend()) {
        qCritical("Restored instruction not kept as a disabled patch");
        return false;
    }
    while (!ws.savedPatches().isEmpty()) ws.forgetSavedPatch(0);
    if (!realModel.isEmpty() || !verified)
        std::fprintf(stderr, "Restauration : %s\n%s\n%s\n%s\n", qPrintable(prompt), qPrintable(result), qPrintable(reply), qPrintable(failure));
    if (!verified || realModel.isEmpty()) return verified;
    const auto changedHex = QByteArray(reinterpret_cast<const char*>(changed.data()), changed.size()).toHex(' ');
    const auto plain = reply.toLower().remove('*').remove('`').trimmed();
    const auto fields = plain.split('\n', Qt::SkipEmptyParts);
    return fields.size() == 3 && fields[0].contains("adresse") && fields[0].contains(QString::number(*target, 16)) &&
           fields[1].contains("avant") && fields[1].contains(changedHex) && fields[2].contains("après") && fields[2].contains(originalHex);
}

// Deux exec sous le même PID, d'abord le même ELF à la même adresse, puis testgame.
static bool testExecReplacement(Workspace& ws, const QString& game)
{
    const auto launcher = qEnvironmentVariable("DOLLYDBG_TEST_EXEC_WORKER");
    if (launcher.isEmpty()) return true;
    QProcess worker;
    worker.start(launcher, {launcher, game});
    if (!worker.waitForStarted() || !worker.waitForReadyRead(5000)) return false;
    const auto marker = worker.readLine().trimmed().toULongLong(nullptr, 16);
    const auto pid = worker.processId();
    QString error;
    if (!marker || !ws.openProcess(pid, true, &error)) return false;
    const auto cleanup = qScopeGuard([&] {
        ws.closeProcess();
        worker.kill();
        worker.waitForFinished();
    });
    ws.debugger()->pause();
    QElapsedTimer timer;
    timer.start();
    while ((!ws.stopped() || !ws.debugger()->lastStop()) && timer.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 25);
    const auto original = cm::disassembleOne(ws.process(), marker);
    if (!ws.stopped() || !original || original->mnemonic == "db") return false;
    const std::vector<uint8_t> edit(original->bytes.size(), 0x90);
    if (edit == original->bytes || !writeCodePatch(ws.process(), *ws.patches(), marker, edit, &error) || !ws.saveSession(&error)) return false;
    ws.notifyPatchesChanged();
    const auto oldSession = ws.sessionPath();
    QFile old(oldSession);
    if (!old.open(QIODevice::ReadOnly)) return false;
    const auto saved = old.readAll();
    if (QJsonDocument::fromJson(saved).object()["patches"].toArray().size() != 1) return false;
    old.close();
    const int oldBreakpoint = ws.debugger()->addBreakpoint(marker, cm::WatchKind::Execute, 1, false, nullptr);
    if (!oldBreakpoint || ws.debugger()->breakpointAt(marker) != oldBreakpoint) return false;

    Assistant agent(ws);
    QString failure;
    int changes = 0;
    QObject::connect(&agent, &Assistant::failed, &agent, [&](const QString& why) { failure = why; });
    QObject::connect(&agent, &Assistant::actionRequested, &agent, [](const QString&) {});
    QObject::connect(&ws, &Workspace::processChanged, &agent, [&] { ++changes; });
    agent.ask("Fais un pas entrant.");
    timer.restart();
    while (!agent.pendingConfirmation() && timer.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 25);
    const auto confirmation = agent.pendingConfirmation();
    if (!confirmation) return false;
    auto replace = [&] {
        if (worker.write("\n") != 1 || !worker.waitForBytesWritten(5000)) return false;
        return worker.waitForReadyRead(5000) && worker.processId() == pid;
    };
    ws.debugger()->resume();
    if (!replace() || worker.readLine().trimmed().toULongLong(nullptr, 16) != marker) return false;
    agent.answerAction(true, confirmation); // sans attendre le minuteur de vérification de l'identité
    std::vector<uint8_t> actual(original->bytes.size());
    if (changes != 1 || agent.busy() || agent.pendingConfirmation() ||
        failure != Assistant::tr("Question interrompue par le changement de processus.") || !ws.patches()->empty() ||
        ws.sessionPath() != oldSession || ws.savedPatches().size() != 1 ||
        ws.debugger()->breakpointAt(marker) || !ws.process().readExact(marker, actual.data(), actual.size()) || actual != original->bytes) {
        std::fprintf(stderr, "Ancien état après exec : changements %d, point actif #%d, %s\n", changes,
                     ws.debugger()->breakpointAt(marker), qPrintable(failure));
        return false;
    }
    if (!replace() || !worker.readLine().startsWith("TestGame DollyDbg") || ws.applySavedPatch(0, &error)) return false;
    if (changes != 2 || !ws.savedPatches().isEmpty() || !ws.patches()->empty() || ws.sessionPath() == oldSession ||
        ws.process().name() != "testgame" || ws.refreshProgramIdentity() || !ws.saveSession(&error) ||
        !old.open(QIODevice::ReadOnly) || old.readAll() != saved) return false;
    std::printf("Remplacement ELF sous le PID %lld : confirmation annulée, adresse 0x%llx réutilisée, session précédente vérifiée.\n",
                static_cast<long long>(pid), static_cast<unsigned long long>(marker));
    return true;
}

// Boucle de l'assistant contre un faux serveur Ollama qui rejoue une conversation écrite d'avance : appel d'outil
// déclaré, appel écrit en JSON dans le texte, action annoncée sans appel (relance), premier jet puis passe de
// vérification, enfin erreur du serveur.
// Relancer, Terminer, Fermer : le programme lancé ici ne survit pas ; un patch appliqué reste dans la session
// même quand le programme meurt avant la fermeture (octets relevés tant qu'il vivait).
// Page Labo : les six questions, posées par l'interface à un programme arrêté.
static bool testLab(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    auto* lab = qobject_cast<LabTool*>(window.toolWidget("lab"));
    const QString program = qEnvironmentVariable("LABTARGET");
    if (!ws || program.isEmpty()) return true;
    auto fail = [&](const QString& what) {
        std::fprintf(stderr, "Labo : %s\n", qPrintable(what));
        if (ws->isOpen()) ws->terminateProgram();
        return false;
    };
    if (!lab) return fail("outil absent");
    auto waitFor = [](const std::function<bool()>& ok) {
        QElapsedTimer t;
        t.start();
        bool done = false; // une seule lecture : l\'état peut changer juste après
        while (!(done = ok()) && t.elapsed() < 15000) QApplication::processEvents(QEventLoop::AllEvents, 20);
        return done;
    };
    auto* run = lab->findChild<QPushButton*>("Primary");
    auto* table = lab->findChild<QTableWidget*>("LabResults");
    if (!run || run->isEnabled()) return fail("bouton actif sans programme");
    QString err;
    if (!ws->launch(program, &err) || !waitFor([&] { return ws->stopped(); })) return fail("lancement : " + err);
    const auto ready = ws->resolve("ready");
    if (!ready) return fail("symboles");
    if (!waitFor([&] { return ws->stopped() && !ws->analyzing() && !ws->analyses().isEmpty(); })) return fail("analyse");
    const auto rip = [&] {
        const auto r = ws->stopped() ? ws->debugger()->registers(ws->debugger()->currentThread()) : std::nullopt;
        return r ? r->rip : 0;
    };
    // Le lancement s'arrête d'abord dans le chargeur, puis au point d'entrée.
    const auto entry = ws->resolve("_start");
    if (!entry || !waitFor([&] { return rip() == *entry; })) return fail(QStringLiteral("point d'entrée, rip %1").arg(rip(), 0, 16));
    auto texts = [&] {
        QString s;
        for (auto* l : lab->findChildren<QLabel*>()) s += l->text() + QLatin1Char('\n');
        for (int r = 0; r < table->rowCount(); ++r)
            for (int c = 0; c < table->columnCount(); ++c) s += table->item(r, c)->text() + QLatin1Char('\n');
        return s;
    };
    int shots = 0;
    auto ask = [&](LabTool::Question q, const char* function, const QString& expected) {
        if (function) {
            emit ws->labRequested(ws->resolve(QString::fromLatin1(function)).value_or(0)); // comme le menu du CPU
            if (!lab->isVisible() || lab->findChild<QLineEdit*>("LabFunction")->text() != QLatin1String(function)) return false;
        }
        lab->ask(q);
        if (!waitFor([&] { return run->isEnabled(); })) return false;
        run->click();
        if (!waitFor([&] { return !lab->running(); })) return false;
        QApplication::processEvents();
        if (const QByteArray dir = qgetenv("DOLLYDBG_GRAB"); !dir.isEmpty())
            window.grab().save(QString::fromLocal8Bit(dir) + QStringLiteral("/lab%1.png").arg(shots++));
        const bool ok = texts().contains(expected);
        if (!ok) std::fprintf(stderr, "%s\n", qPrintable(texts()));
        return ok;
    };
    // À l'entrée de unlock("je-tente") : un mot déchiffré sur place, comparé d'un bloc.
    const auto unlock = ws->resolve("unlock");
    if (!unlock) return fail("unlock absente");
    ws->debugger()->runTo(*unlock);
    if (!waitFor([&] { return rip() == *unlock; })) return fail("arrêt dans unlock()");
    auto edit = [&](const char* name) { return lab->findChild<QLineEdit*>(QString::fromLatin1(name)); };
    auto* place = lab->findChild<QComboBox*>("LabPlace0");
    if (!place || place->count() != 16 || !edit("LabStop") || !edit("LabChange0")) return fail("champs de « Et si… ? »");
    emit ws->labStopRequested(*unlock); // montre la page
    if (!lab->isVisible() || edit("LabStop")->text().isEmpty()) return fail("envoi depuis le CPU");
    if (!ask(LabTool::WhatIf, nullptr, QApplication::translate("LabTool", "Le programme est déjà à cette adresse"))) return fail("arrêt sur place");
    edit("LabStop")->clear();
    if (!ask(LabTool::WhatIf, nullptr, "sesame42") || !edit("LabStop")->isVisible() || edit("LabFunction")->isVisible()) return fail("texte déchiffré");
    place->setEditText("rdi+0");
    auto* kind = place->parentWidget()->findChildren<QComboBox*>().last();
    kind->setCurrentIndex(kind->findText(QApplication::translate("LabTool", "Texte")));
    edit("LabChange0")->setText("sesame42");
    if (!ask(LabTool::WhatIf, nullptr, "unlocked") || !texts().contains("write") || !texts().contains("unlock+")) return fail("branche basculée");
    // Arrêt choisi : l'instruction où mène la bonne réponse ; sans le changement, le programme n'y passe pas.
    uint64_t target = 0;
    for (int r = 0; r < table->rowCount() && !target; ++r) target = table->item(r, 3)->data(Qt::UserRole + 1).toULongLong();
    emit ws->labStopRequested(target);
    if (edit("LabStop")->text().isEmpty() || !ask(LabTool::WhatIf, nullptr, "unlock+") || texts().contains("write")) return fail("arrêt choisi");
    edit("LabStop")->setText("rien_de_connu");
    if (ask(LabTool::WhatIf, nullptr, "rien_de_connu") == false) return fail("arrêt inconnu"); // guillemets de la langue
    edit("LabStop")->clear();
    // Registre changé, envoyé par le panneau Registres : pointeur invalide.
    place->clearEditText();
    edit("LabChange0")->clear();
    emit ws->labChangeRequested("rdi", 0, 16);
    if (place->currentText() != "rdi" || edit("LabChange0")->text() != "0x10" || kind->isEnabled() || !ask(LabTool::WhatIf, nullptr, "SIGSEGV")) return fail("registre changé");
    place->clearEditText();
    edit("LabChange0")->clear();
    // Octets envoyés par l'éditeur hexa : étudiés depuis l'arrêt.
    const auto regs = ws->debugger()->registers(ws->debugger()->currentThread());
    emit ws->labBytesRequested(regs->rdi, 8);
    if (!ask(LabTool::Influence, nullptr, "unlock+") || table->rowCount() != 8) return fail("octets envoyés au Labo");
    if (!ask(LabTool::Compare, nullptr, "sesame42") || table->rowCount() != 1) return fail("comparaison d'un bloc, depuis l'arrêt");
    lab->findChild<QComboBox*>("LabInfluenceFrom")->setCurrentIndex(0);
    if (edit("LabStop")->isVisible() || !edit("LabFunction")->isVisible()) return fail("lignes du formulaire");
    ws->debugger()->runTo(*ready);
    if (!waitFor([&] { return rip() == *ready; })) return fail(QStringLiteral("arrêt dans ready(), rip %1").arg(rip(), 0, 16));
    if (!ask(LabTool::Formula, "mba_add", "f(x, y) = x + y")) return fail("formule");
    if (!ask(LabTool::Formula, "touches_file", "write")) return fail("appel système non signalé");
    // Appels libres : arguments conservés entre deux essais, et même appel rejouable en Lua.
    auto* count = lab->findChild<QComboBox*>("LabCallCount");
    auto* result = lab->findChild<QComboBox*>("LabCallReturn");
    auto* copy = lab->findChild<QPushButton*>("LabCopyLua");
    auto* size = lab->findChild<QSpinBox*>("LabCallSize0");
    auto* first = lab->findChild<QComboBox*>("LabCallKind0");
    auto* second = lab->findChild<QComboBox*>("LabCallKind1");
    if (!count || !result || !copy || !size || !first || !second || copy->isVisible()) return fail("formulaire d'appel");
    auto select = [](QComboBox* box, const char* text) { box->setCurrentText(QApplication::translate("LabTool", text)); };
    auto replay = [&](const QString& check) {
        copy->click();
        const QString script = QApplication::clipboard()->text();
        LuaEngine lua(*ws);
        lua.output = [](const QString& msg, bool error) { if (error) std::fprintf(stderr, "%s\n", qPrintable(msg)); };
        return script.contains("lab.call(") && lua.run("local r = (function() " + script + " end)()\nassert(r.status == 'returned' and " + check + ")");
    };
    count->setCurrentIndex(0);
    if (!ask(LabTool::Call, "greeting", "Bonjour, Labo !") || !copy->isVisible() || edit("LabCallValue0")->isVisible()) return fail("retour texte");
    count->setCurrentIndex(2);
    edit("LabCallValue0")->setText("40");
    edit("LabCallValue1")->setText("0x2");
    if (!ask(LabTool::Call, "mba_add", "42 (0x2A)") || !replay("r.result == 42")) return fail("appel de mba_add");
    edit("LabCallValue0")->setText("-3");
    select(result, "Entier signé 32 bits");
    if (!ask(LabTool::Call, nullptr, "-1 (0xFFFFFFFF)") || !replay("r.result == -1")) return fail("entier signé");
    const auto upper = ws->resolve("upper");
    auto* prototype = lab->findChild<QLabel*>("LabCallPrototype");
    auto* keep = lab->findChild<QPushButton*>("LabKeepCall");
    auto* graph = lab->findChild<QPushButton*>("LabCallGraph");
    if (!upper || !prototype || !keep || !graph) return fail("commandes de comparaison");
    auto labText = [](const char* s) { return QApplication::translate("LabTool", s); };
    auto upperForm = [&] {
        return prototype->isVisible() && prototype->text().contains("upper") && count->currentIndex() == 1 &&
               first->currentText() == labText("Texte (UTF-8)") && result->currentText() == labText("Aucun (void)");
    };
    emit ws->labRequested(*upper);
    if (ws->sources()->functionInfo(*upper) && !upperForm()) return fail("prototype de débogage : " + prototype->text());
    ws->setTypeAt(*upper, "void upper(char *word)");
    if (!upperForm() || !prototype->text().contains("word")) return fail("prototype C : " + prototype->text());
    select(first, "Adresse");
    lab->ask(LabTool::Call);
    if (first->currentText() != labText("Adresse")) return fail("correction du prototype perdue");
    ws->setTypeAt(*upper, {});
    select(first, "Texte (UTF-8)");
    select(result, "Aucun (void)");
    edit("LabCallValue0")->setText("bonjour");
    if (!ask(LabTool::Call, "upper", "BONJOUR") || !texts().contains("bonjour") || table->rowCount() != 1) return fail("texte modifié sur place");
    keep->click();
    edit("LabCallValue0")->setText("Bonjour");
    if (!ask(LabTool::Call, nullptr, "BONJOUR") || !ws->labPaths() || ws->labPaths()->function != *upper || !graph->isVisible())
        return fail("comparaison de deux appels");
    auto rowOf = [&](const char* what) {
        for (int i = 0; i < table->rowCount(); ++i)
            if (table->item(i, 0)->text() == labText(what)) return i;
        return -1;
    };
    const int changed = rowOf("Octets modifiés"), branch = rowOf("Premier saut différent");
    if (changed < 0 || table->item(changed, 2)->text() != "7" || table->item(changed, 3)->text() != "6" ||
        branch < 0 || table->item(branch, 2)->text() == table->item(branch, 3)->text()) return fail("chemins ou octets modifiés");
    emit table->cellDoubleClicked(branch, 1);
    if (!waitFor([&] { return ws->codeCursor() > *upper && ws->codeCursor() < *upper + 0x80; })) return fail("saut dans le CPU");
    graph->click();
    auto* graphTool = window.toolWidget("graph");
    auto* legend = graphTool ? graphTool->findChild<QWidget*>("LabPathLegend") : nullptr;
    if (!legend || !waitFor([&] { return legend->isVisible(); })) return fail("chemins sur le graphe");
    if (const QByteArray dir = qgetenv("DOLLYDBG_GRAB"); !dir.isEmpty())
        window.grab().save(QString::fromLocal8Bit(dir) + QStringLiteral("/labgraph.png"));
    auto* backToLab = legend->findChild<QToolButton*>("LabGraphBack");
    if (!backToLab) return fail("retour au Labo absent");
    backToLab->click();
    if (!lab->isVisible() || !ws->labPaths() || rowOf("Premier saut différent") != branch) return fail("retour du graphe au Labo");
    edit("LabCallValue0")->setText("bonjour");
    if (!ask(LabTool::Call, nullptr, labText("Même chemin dans la fonction")) || rowOf("Premier saut différent") >= 0)
        return fail("deux appels identiques");
    keep->click();
    if (ws->labPaths() || !legend->isHidden() || graph->isVisible() || rip() != *ready) return fail("fin de la comparaison");
    edit("LabCallValue0")->setText(" é\"\\abc ");
    if (!replay(QStringLiteral(R"(r.buffers[1] == ' é"\\ABC ')"))) return fail("guillemets et UTF-8 en Lua");
    if (!ask(LabTool::Call, "touches_file", "write")) return fail("appel bloqué");
    count->setCurrentIndex(3);
    select(first, "Tampon de sortie");
    size->setValue(3);
    select(second, "Octets (hexa)");
    edit("LabCallValue1")->setText("41 00 43");
    edit("LabCallValue2")->setText("3");
    if (!ask(LabTool::Call, "encode", "03 43 03") || !size->isVisible() || edit("LabCallValue0")->isVisible() ||
        !replay("r.output == string.char(3, 67, 3) and r.buffers[2] == string.char(65, 0, 67)")) return fail("tampon de sortie et octet nul");
    select(first, "Adresse");
    edit("LabCallValue0")->setText("normalCounter");
    const auto counter = ws->resolve("normalCounter");
    if (!counter || !ask(LabTool::Call, nullptr, "normalCounter") || !texts().contains("03 43 03") || !replay("r.buffers[2]:byte() == 65") ||
        ws->process().readValue<int>(*counter) != 0 || rip() != *ready) return fail("adresse de variable, original intact");
    const QString copied = labText("Appel Lua copié.");
    const QString invalidHex = labText("Octets illisibles");
    const QString previous = QApplication::clipboard()->text();
    if (!texts().contains(copied) || !table->isVisible()) return fail("résultat perdu après une copie réussie");
    edit("LabCallValue1")->setText("0G");
    copy->click();
    if (texts().contains(copied) || !texts().contains(invalidHex) || !texts().contains(labText("Copie impossible. Presse-papiers inchangé.")) ||
        QApplication::clipboard()->text() != previous || table->rowCount() || keep->isEnabled()) return fail("copie invalide après une réussite");
    edit("LabCallValue1")->setText("41 00 44");
    copy->click();
    if (!texts().contains(copied) || texts().contains(invalidHex) || QApplication::clipboard()->text() == previous)
        return fail("erreur de copie encore affichée après correction");
    edit("LabCallValue1")->setText("0G");
    if (!ask(LabTool::Call, nullptr, invalidHex) || table->rowCount() || texts().contains(copied)) return fail("octets invalides");
    edit("LabCallValue1")->setText("41 00 43");
    copy->click();
    if (texts().contains(invalidHex) || QApplication::clipboard()->text() != previous) return fail("erreur d'appel après correction et copie");
    edit("LabCallValue0")->setText("aucune_adresse");
    if (!ask(LabTool::Call, nullptr, QApplication::translate("LabTool", "Adresse introuvable"))) return fail("adresse inconnue");
    select(first, "Tampon de sortie");
    select(second, "Tampon de sortie");
    if (!ask(LabTool::Call, nullptr, QApplication::translate("LabTool", "Un seul tampon de sortie"))) return fail("sortie en double");
    select(first, "Entier");
    select(second, "Entier");
    select(result, "Automatique");
    count->setCurrentIndex(1);
    edit("LabCallValue0")->setText("16");
    if (!ask(LabTool::Call, "crashes", "SIGSEGV") || rip() != *ready) return fail("plantage dans le double");
    if (!ask(LabTool::Call, "touches_memory", "normalCounter")) return fail("écriture en mémoire");
    keep->click();
    edit("LabCallValue0")->setText("42");
    if (!ask(LabTool::Call, nullptr, "normalCounter") || rowOf("Registre final") < 0 || ws->process().readValue<int>(*counter) != 0)
        return fail("comparaison des registres et de la mémoire");
    emit ws->labRequested(*upper);
    if (ws->labPaths() || keep->isEnabled()) return fail("changement de fonction");
    select(first, "Entier");
    count->setCurrentIndex(3);
    edit("LabCallValue0")->setText("1");
    edit("LabCallValue1")->setText("2");
    lab->findChild<QLineEdit*>("LabInput")->setText("Labo!7");
    if (!ask(LabTool::Influence, "check", "check+") || table->rowCount() != 6) return fail("influence");
    // Instructions touchées : marquées dans le CPU, toutes dans check(), jusqu'à la fermeture du programme.
    const auto check = ws->resolve("check");
    if (!check || ws->labMarks().empty() || ws->labMarks().begin()->first < *check || ws->labMarks().rbegin()->first > *check + 0x200) return fail("marques du CPU");
    emit ws->codeRequested(*check);
    QApplication::processEvents();
    if (const QByteArray dir = qgetenv("DOLLYDBG_GRAB"); !dir.isEmpty())
        if (auto* cpu = window.toolWidget("cpu")) cpu->grab().save(QString::fromLocal8Bit(dir) + QStringLiteral("/labcpu.png"));
    if (!ask(LabTool::Climb, "check", "Labo!7")) return fail("escalade");
    if (!ask(LabTool::Climb, "licence", "K7-blocs-Labo-42")) return fail("relais de l'escalade par les blocs");
    edit("LabInput")->setText("abc");
    if (!ask(LabTool::Compare, "password", "tournesol") || !ask(LabTool::Compare, "hashed", QApplication::translate("LabTool", "Une comparaison dépend de l'entrée"))) return fail("comparaisons");
    if (!ask(LabTool::Compare, "scramble", QApplication::translate("LabTool", "Aucune comparaison trouvée"))) return fail("pas de comparaison");
    // Longueur, puis deux blocs de 8 octets, ou un seul memcmp quand le compilateur l'appelle (GCC 13 et 14 en -O1).
    if (!ask(LabTool::Compare, "licence", "K7-blocs-Labo-42") || table->rowCount() < 2 || table->rowCount() > 3)
        return fail(QStringLiteral("comparaison par blocs (%1 lignes)").arg(table->rowCount()));
    lab->findChild<QLineEdit*>("LabIn0")->setText("hello");
    lab->findChild<QLineEdit*>("LabOut0")->setText("0x4F9F2CAB");
    if (!ask(LabTool::Find, nullptr, "fnv1a") || table->rowCount() != 1) return fail("fonction par l'exemple");
    // Programme fermé pendant une expérience : elle s'arrête proprement.
    lab->ask(LabTool::Climb);
    run->click();
    if (!lab->running()) return fail("expérience non lancée");
    const uint32_t pid = ws->process().pid();
    ws->terminateProgram();
    if (!waitFor([&] { return !ws->isOpen() && !lab->running(); }) || run->isEnabled()) return fail("fermeture pendant une expérience");
    if (!waitFor([&] { return ::kill(static_cast<pid_t>(pid), 0) != 0; })) return fail("programme encore là");
    if (!ws->labMarks().empty()) return fail("marques gardées après la fermeture");
    if (!table->isHidden() || table->rowCount() || texts().contains(labText("Expérience arrêtée")))
        return fail("résultat tardif après la fermeture du programme");
    // Textes de Qt et de std::string : objet reconnu à l'arrêt, ou construit pour l'appel ; comparaison dans une fonction appelée.
    if (const QString text = qEnvironmentVariable("LABTEXT"); !text.isEmpty()) {
        if (!ws->launch(text, &err) || !waitFor([&] { return ws->stopped(); })) return fail("lancement, textes : " + err);
        if (!waitFor([&] { return ws->stopped() && !ws->analyzing() && !ws->analyses().isEmpty(); })) return fail("analyse, textes");
        const auto start = ws->resolve("_start"), nested = ws->resolve("nested");
        if (!start || !nested || !waitFor([&] { return rip() == *start; })) return fail("point d'entrée, textes");
        ws->debugger()->runTo(*nested);
        if (!waitFor([&] { return rip() == *nested; })) return fail("arrêt dans nested()");
        emit ws->labBytesRequested(ws->debugger()->registers(ws->debugger()->currentThread())->rdi, 24);
        if (!ask(LabTool::Compare, nullptr, "« tournesol »")) return fail("QString depuis l'arrêt");
        lab->findChild<QComboBox*>("LabInfluenceFrom")->setCurrentIndex(0);
        auto* order = lab->findChild<QComboBox*>("LabOrder");
        order->setCurrentIndex(3);
        if (!ask(LabTool::Compare, "qlatin", "« girouette »")) return fail("QString construit");
        order->setCurrentIndex(4);
        if (!ask(LabTool::Compare, "entered", "« un moulin sans ses ailes »")) return fail("std::string construit");
        order->setCurrentIndex(0);
        ws->terminateProgram();
        if (!waitFor([&] { return !ws->isOpen() && !lab->running(); })) return fail("fermeture, textes");
        if (!edit("LabAddress")->text().isEmpty() || !table->isHidden() || table->rowCount() || texts().contains("un moulin sans ses ailes"))
            return fail("adresse ou réponse de l'ancien programme encore présente");
    }
    // Programme 32 bits : fonction fastcall, reconnue ; le réglage de la page force la pile.
    auto* stackOnly = lab->findChild<QCheckBox*>("LabStackOnly");
    if (!stackOnly || !stackOnly->isHidden()) return fail("réglage 32 bits affiché à tort");
    const QString program32 = qEnvironmentVariable("LABTARGET32");
    if (program32.isEmpty()) return true;
    if (!ws->launch(program32, &err) || !waitFor([&] { return ws->stopped(); })) return fail("lancement 32 bits : " + err);
    if (!waitFor([&] { return ws->stopped() && !ws->analyzing() && !ws->analyses().isEmpty(); })) return fail("analyse 32 bits");
    const auto entry32 = ws->resolve("_start"), ready32 = ws->resolve("ready");
    if (!entry32 || !ready32 || !waitFor([&] { return rip() == *entry32; })) return fail("point d'entrée 32 bits");
    ws->debugger()->runTo(*ready32);
    if (!waitFor([&] { return rip() == *ready32; })) return fail("arrêt dans ready() en 32 bits");
    if (!ask(LabTool::Call, "fast_sum", "321 (0x141)") || !replay("r.result == 321") || table->rowCount()) return fail("appel en fastcall");
    stackOnly->setChecked(true);
    if (!ask(LabTool::Call, "stack_sum", "21 (0x15)") || !replay("r.result == 21") || !QApplication::clipboard()->text().contains("stack = true") || table->rowCount())
        return fail("appel par la pile en 32 bits");
    keep->click();
    edit("LabCallValue0")->setText("5");
    if (!ask(LabTool::Call, nullptr, labText("Même chemin dans la fonction")) || !table->item(0, 3)->text().startsWith("25"))
        return fail("comparaison 32 bits");
    keep->click();
    edit("LabCallValue0")->setText("0x100000000");
    if (!ask(LabTool::Call, nullptr, QApplication::translate("LabTool", "Nombre trop grand"))) return fail("dépassement en 32 bits");
    stackOnly->setChecked(false);
    const QString sum = QStringLiteral("f(x, y) = x + 0xA * y");
    if (!ask(LabTool::Formula, "fast_sum", sum) || stackOnly->isHidden()) return fail("formule en fastcall");
    stackOnly->setChecked(true);
    if (!ask(LabTool::Formula, "fast_sum", "f(x, y)") || texts().contains(sum)) return fail("pile forcée");
    stackOnly->setChecked(false);
    ws->terminateProgram();
    if (!waitFor([&] { return !ws->isOpen() && !lab->running(); }) || !stackOnly->isHidden()) return fail("fermeture 32 bits");
    if (texts().contains("f(x, y)")) return fail("formule de l'ancien programme encore affichée");
    return true;
}

// « Quel est le mot de passe ? » : le bouton du Labo trouve la réponse d'un défi complet, récit compris, sans bloquer l'interface.
static bool testCrackButton(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    auto* lab = qobject_cast<LabTool*>(window.toolWidget("lab"));
    const QString program = qEnvironmentVariable("CRACKTARGET");
    if (!ws || program.isEmpty()) return true;
    auto fail = [&](const QString& what) {
        std::fprintf(stderr, "Mot de passe : %s\n", qPrintable(what));
        if (ws->isOpen()) ws->terminateProgram();
        return false;
    };
    if (!lab) return fail("outil absent");
    auto waitFor = [](const std::function<bool()>& ok, int ms = 15000) {
        QElapsedTimer t;
        t.start();
        bool done = false;
        while (!(done = ok()) && t.elapsed() < ms) QApplication::processEvents(QEventLoop::AllEvents, 20);
        return done;
    };
    auto* run = lab->findChild<QPushButton*>("Primary");
    auto* table = lab->findChild<QTableWidget*>("LabResults");
    QString err;
    if (!ws->launch(program, &err) || !waitFor([&] { return ws->stopped(); })) return fail("lancement : " + err);
    if (!waitFor([&] { return ws->stopped() && !ws->analyzing() && !ws->analyses().isEmpty(); })) return fail("analyse");
    emit ws->labRequested(ws->resolve("main").value_or(0)); // montre la page Labo
    lab->ask(LabTool::Crack);
    if (lab->findChild<QLineEdit*>("LabFunction")->isVisible()) return fail("champ de fonction visible");
    if (!waitFor([&] { return run->isEnabled(); })) return fail("bouton inactif");
    run->click();
    if (!lab->running()) return fail("recherche pas lancée");
    if (!waitFor([&] { return !lab->running(); }, 120000)) return fail("recherche trop longue");
    QApplication::processEvents();
    QString s;
    for (auto* l : lab->findChildren<QLabel*>()) s += l->text() + QLatin1Char('\n');
    for (int r = 0; r < table->rowCount(); ++r) s += table->item(r, 0)->text() + QLatin1Char('\n');
    if (const QByteArray dir = qgetenv("DOLLYDBG_GRAB"); !dir.isEmpty()) window.grab().save(QString::fromLocal8Bit(dir) + QStringLiteral("/labcrack.png"));
    if (!s.contains(QStringLiteral("0rch3str")) || table->rowCount() < 4) {
        std::fprintf(stderr, "%s\n", qPrintable(s));
        return fail("réponse absente");
    }
    ws->terminateProgram();
    if (!waitFor([&] { return !ws->isOpen(); })) return fail("fermeture");
    return true;
}

// Page Débogage : accueil sans programme, onglets lisibles, indicateurs, points d'arrêt nommés, bandeau d'erreur.
// Pages Mémoire, Triche, Analyse, Hexa et Labo : listes tenues à jour, graphe et fonction proposés à l'arrivée,
// panneaux vides qui disent comment les remplir.
// Ce qui se lit sans cliquer : arguments de l'appel courant, pointeurs suivis, valeurs changées depuis l'arrêt
// précédent, aperçus au survol, endroits visités.
static bool testReadingAids(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    const QString game = qEnvironmentVariable("TESTGAME");
    if (!ws || game.isEmpty()) return true;
    auto fail = [](const QString& what) {
        std::fprintf(stderr, "\nAides à la lecture : %s\n", qPrintable(what));
        return false;
    };
    auto waitFor = [](const std::function<bool()>& ok) {
        QElapsedTimer t;
        t.start();
        bool done = false; // une seule lecture : l\'état peut changer juste après
        while (!(done = ok()) && t.elapsed() < 6000) QApplication::processEvents(QEventLoop::AllEvents, 20);
        return done;
    };
    auto* memory = window.menuBar()->findChild<QMenu*>("memoryMenu");
    if (!memory || memory->actions().size() < 6) return fail("menu Mémoire incomplet");

    window.findChild<QButtonGroup*>()->button(MainWindow::PageDebug)->click();
    window.resize(1500, 900);
    QString err;
    if (!ws->launch(game, &err) || !waitFor([&] { return ws->stopped(); })) return fail("lancement : " + err);
    const auto closeGame = qScopeGuard([ws] { ws->closeProcess(); });
    if (!waitFor([&] { return ws->resolve(QStringLiteral("tally")).has_value(); })) return fail("tally introuvable");
    const uint64_t tally = *ws->resolve(QStringLiteral("tally"));
    auto* dbg = ws->debugger();
    auto regs = [&] { return dbg->registers(dbg->currentThread()).value_or(cm::CpuRegisters{}); };
    auto at = [&](uint64_t address) { return waitFor([&] { return ws->stopped() && regs().rip == address; }); };
    dbg->runTo(tally);
    if (!waitFor([&] {
            if (ws->stopped() && regs().rip != tally) dbg->runTo(tally);
            return ws->stopped() && regs().rip == tally;
        }))
        return fail("pas d'arrêt dans tally");

    auto call = [&] {
        const auto r = regs();
        const auto xmm = dbg->xmm(dbg->currentThread());
        const auto ins = cm::disassembleOne(ws->process(), r.rip);
        const auto analysis = ws->analysis(r.rip);
        return ins ? describeCall({ws->process(), ws->symbols(), analysis.get(), ws->sources(), r, &xmm}, *ins) : QString();
    };
    if (!call().startsWith(QLatin1String("tally("))) return fail("entrée de tally : " + call());

    // Le printf qui suit l'appel de tally, dans main.
    uint64_t back = 0, printf = 0;
    ws->process().readExact(regs().rsp, &back, 8);
    auto* view = window.toolWidget("cpu")->findChild<DisasmView*>();
    for (const cm::Instruction& ins : cm::disassemble(ws->process(), back, 40))
        if (ins.isCall) {
            printf = ins.address;
            break;
        }
    dbg->runTo(printf);
    if (!printf || !at(printf)) return fail("pas d'arrêt sur printf");
    const QString text = call();
    for (const char* part : {"printf", "\"[%s] Vie: %d", "\"Heros\", 93, 51.5, 12.25, 1025)"})
        if (!text.contains(QLatin1String(part))) return fail("arguments de printf : " + text);
    if (!view->targetPreview(*cm::disassembleOne(ws->process(), printf)).contains("jmp")) return fail("pas d'aperçu de la destination de l'appel");

    // Pointeurs : une case qui mène à l'objet joueur, à travers une variable globale.
    const auto world = ws->resolve(QStringLiteral("g_world"));
    uint64_t object = 0, player = 0;
    if (!world || !ws->process().readExact(*world, &object, 8) || !ws->process().readExact(object + 40, &player, 8)) return fail("g_world illisible");
    const QString chain = describeChain(ws->process(), ws->symbols(), {}, object + 40, true);
    if (chain != QStringLiteral("→ \"Heros\"")) return fail("chaîne de pointeurs : " + chain);
    const QString preview = previewAddress(ws->process(), ws->symbols(), {}, player, true);
    if (!preview.contains("48 65 72 6F 73") || !preview.contains("Heros")) return fail("aperçu de la mémoire : " + preview);

    if (const QString dir = qEnvironmentVariable("DOLLYDBG_GRAB"); !dir.isEmpty()) {
        QApplication::processEvents();
        window.grab().save(dir + "/appel.png");
        QLabel data(preview), code(view->targetPreview(*cm::disassembleOne(ws->process(), back - 5)));
        data.grab().save(dir + "/apercu-donnees.png");
        code.grab().save(dir + "/apercu-code.png");
    }

    // Valeurs changées : l'adresse de retour qu'écrit l'appel (celle de tally y était), puis l'expérience du joueur.
    auto* stack = window.toolWidget("stack")->findChild<QTableWidget*>();
    auto* hexa = window.toolWidget("hex")->findChild<HexEditor*>();
    hexa->gotoOffset(player);
    window.toolWidget("hex")->show();
    hexa->viewport()->repaint();
    if (hexa->changedSinceStop(player + 30)) return fail("octet coloré sans avoir changé");
    dbg->stepInto();
    if (!waitFor([&] { return ws->stopped() && regs().rip != printf && stack->rowCount() > 0 && stack->item(0, 1)->foreground().color() == theme::code::Changed; }))
        return fail("adresse de retour non signalée dans la pile");
    if (!stack->item(0, 1)->toolTip().contains(QString::number(back, 16).toUpper())) return fail("valeur précédente absente : " + stack->item(0, 1)->toolTip());
    dbg->runTo(tally);
    if (!at(tally)) return fail("pas de second passage dans tally");
    if (!waitFor([&] { return hexa->changedSinceStop(player + 30) || hexa->changedSinceStop(player + 29); })) return fail("expérience changée non signalée dans l'hexa");
    if (hexa->changedSinceStop(player)) return fail("nom du joueur signalé à tort");

    // Endroits visités.
    auto* backButton = window.toolWidget("cpu")->findChild<QToolButton*>("cpuBack");
    auto* forwardButton = window.toolWidget("cpu")->findChild<QToolButton*>("cpuForward");
    const auto damage = ws->resolve(QStringLiteral("takeDamage"));
    const uint64_t other = damage ? *damage : back;
    emit ws->codeRequested(other);
    emit ws->codeRequested(printf);
    if (forwardButton->isEnabled() || !backButton->isEnabled()) return fail("boutons retour et avance");
    backButton->click();
    if (view->selection() != other) return fail("retour");
    backButton->click();
    if (view->selection() != tally) return fail("retour à l'instruction courante");
    forwardButton->click();
    forwardButton->click();
    if (view->selection() != printf || forwardButton->isEnabled()) return fail("avance");

    auto* bar = dynamic_cast<ModuleBar*>(window.toolWidget("cpu")->findChild<QWidget*>("cpuModuleBar"));
    const auto mod = ws->process().moduleAt(tally);
    if (!bar || !bar->isVisible() || !mod || bar->width() < 100 || bar->addressAt(0) != mod->base ||
        bar->addressAt(bar->width() - 1) != mod->end() - 1) return fail("bornes de la bande du CPU");
    const QString mark = ws->addressExpression(tally);
    ws->table()->addBookmark(mark, QStringLiteral("mon repère"));
    const auto remove = qScopeGuard([&] { ws->table()->removeBookmark(mark); });
    const int x = bar->position(tally);
    if (!bar->description(x).contains(".text") || !bar->description(x).contains("tally")) return fail("section et symbole de la bande");
    if (!bar->description(x).contains("mon repère") || bar->addressAt(x) != tally) return fail("repère absent");
    if (!ws->toggleBreakpoint(tally) || !bar->description(x).contains(QObject::tr("Point d'arrêt")) || !ws->toggleBreakpoint(tally))
        return fail("point d'arrêt absent de la bande");
    if (!(bar->focusPolicy() & Qt::TabFocus) || !view->accessibleDescription().contains(QString::number(printf, 16)))
        return fail("description accessible du désassembleur");
    auto previewBookmark = [&] {
        bar->setFocus();
        sendPanelKey(bar, Qt::Key_Home);
        // Une session restaurée peut déjà contenir un point d'arrêt avant tally (par exemple dans main).
        const size_t count = dbg->breakpoints().size() + ws->table()->bookmarks().size() + 1;
        for (size_t i = 0; i < count; ++i) {
            sendPanelKey(bar, Qt::Key_Down);
            if (bar->accessibleDescription().contains("mon repère")) return true;
        }
        return false;
    };
    if (!previewBookmark() || view->selection() != printf) return fail("prévisualisation du repère au clavier");
    sendPanelKey(bar, Qt::Key_Escape);
    if (!view->hasFocus() || view->selection() != printf) return fail("annulation de la prévisualisation");
    if (!previewBookmark()) return fail("retour au repère après annulation");
    sendPanelKey(bar, Qt::Key_Return);
    if (view->selection() != tally || !view->hasFocus()) return fail("activation du repère au clavier");
    backButton->click();
    if (view->selection() != printf) return fail("historique après activation clavier");
    auto mouse = [&](QEvent::Type type, int pos, Qt::MouseButton button, Qt::MouseButtons buttons) {
        const QPoint pt(pos, 8);
        QMouseEvent event(type, pt, bar->mapToGlobal(pt), button, buttons, Qt::NoModifier);
        QApplication::sendEvent(bar, &event);
    };
    mouse(QEvent::MouseButtonPress, 1, Qt::LeftButton, Qt::LeftButton);
    mouse(QEvent::MouseMove, x, Qt::NoButton, Qt::LeftButton);
    mouse(QEvent::MouseButtonRelease, x, Qt::LeftButton, Qt::NoButton);
    if (view->selection() != tally) return fail("glissement sur la bande");
    backButton->click();
    if (view->selection() != printf) return fail("retour après glissement");
    uint64_t data = 0;
    const auto link = QObject::connect(ws, &Workspace::dataRequested, bar, [&](uint64_t a) { data = a; });
    bar->setFocus();
    sendPanelKey(bar, Qt::Key_End);
    if (!bar->accessibleDescription().contains(QString::number(mod->end() - 1, 16))) return fail("fin du module au clavier");
    sendPanelKey(bar, Qt::Key_Home);
    sendPanelKey(bar, Qt::Key_Space);
    if (data != mod->base) return fail("données de la bande au clavier");
    data = 0;
    mouse(QEvent::MouseButtonPress, 0, Qt::LeftButton, Qt::LeftButton);
    mouse(QEvent::MouseButtonRelease, 0, Qt::LeftButton, Qt::NoButton);
    QObject::disconnect(link);
    if (data != mod->base) return fail("ouverture des données dans l'hexa");

    // Les arrêts et la trace alimentent les mêmes repères. Naviguer et effacer ne changent pas la trace.
    if (!ws->visitedCode().contains(tally) || !ws->visitedCode().contains(printf)) return fail("arrêts oubliés");
    ws->clearVisitedCode();
    view->navigateTo(tally);
    if (!ws->visitedCode().empty()) return fail("navigation prise pour une exécution");
    dbg->trace(6, false);
    if (!waitFor([&] { return ws->stopped() && ws->visitedCode().size() == 6; })) return fail("trace de six instructions");
    const auto trace = dbg->traceLog();
    if (trace.size() != 6) return fail("taille de la trace");
    for (const auto& step : trace)
        if (!ws->visitedCode().contains(step.address)) return fail("instruction de la trace oubliée");
    for (auto* dlg : window.findChildren<TraceDialog*>()) dlg->close();
    auto turquoise = [](const QImage& image) {
        for (int y = 0; y < image.height(); ++y)
            for (int x = 0; x < image.width(); ++x)
                if (image.pixel(x, y) == theme::code::Visited.rgba()) return true;
        return false;
    };
    if (!turquoise(view->viewport()->grab().toImage()) || !turquoise(bar->grab().toImage())) return fail("coloration du CPU");
    auto* graph = dynamic_cast<GraphTool*>(window.toolWidget("graph"));
    if (!graph) return fail("graphe absent");
    graph->showFunction(tally);
    auto* scene = graph->findChild<QGraphicsView*>()->scene();
    auto graphMarked = [&] {
        QImage image(scene->itemsBoundingRect().size().toSize().boundedTo(QSize(3000, 3000)), QImage::Format_ARGB32);
        image.fill(Qt::transparent);
        QPainter painter(&image);
        scene->render(&painter, {}, scene->itemsBoundingRect());
        painter.end();
        return turquoise(image);
    };
    if (!graphMarked()) return fail("coloration du graphe");
    emit view->clearVisitedCodeRequested();
    if (!ws->visitedCode().empty() || graphMarked() || dbg->traceLog().size() != 6) return fail("effacement des marques");
    dbg->stepInto();
    if (!waitFor([&] { return ws->stopped() && ws->visitedCode().size() == 1; })) return fail("trace réapparue après effacement");
    return true;
}

#ifdef Q_OS_LINUX
// Tient lieu de Ghidra : même ligne de commande, même dialogue, réponses connues. Comme lui, il refuse un projet
// rangé dans un dossier caché.
static void pressKey(QWidget* w, Qt::Key key)
{
    QKeyEvent press(QEvent::KeyPress, key, Qt::NoModifier), release(QEvent::KeyRelease, key, Qt::NoModifier);
    QApplication::sendEvent(w, &press);
    QApplication::sendEvent(w, &release);
}

static void clickAt(QWidget* w, const QPoint& pos)
{
    const QPointF global = w->mapToGlobal(pos);
    QMouseEvent press(QEvent::MouseButtonPress, pos, global, Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
    QMouseEvent release(QEvent::MouseButtonRelease, pos, global, Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
    QApplication::sendEvent(w, &press);
    QApplication::sendEvent(w, &release);
}

static bool testClassDetails(MainWindow& window)
{
    const auto file = qEnvironmentVariable("DOLLYDBG_TEST_CLASS_DETAILS");
    if (file.isEmpty()) return true;
    auto* ws = window.findChild<Workspace*>();
    QString error;
    if (!ws || !ws->launch(file, &error)) return false;
    const auto closeGame = qScopeGuard([ws] { ws->closeProcess(); });
    emit ws->toolRequested(QStringLiteral("classes"));
    auto* panel = window.toolWidget("classes");
    auto* tree = panel->findChild<QTreeWidget*>("classes");
    auto* filter = panel->findChild<QLineEdit*>("filter");
    if (!tree || !filter) return false;
    QElapsedTimer timer;
    timer.start();
    while (!tree->topLevelItemCount() && timer.elapsed() < 8000) QApplication::processEvents(QEventLoop::AllEvents, 20);
    const auto clear = qScopeGuard([filter] { filter->clear(); });
    filter->setText("catalog::Item::Item(int)");
    const auto matches = tree->findItems("catalog::Item", Qt::MatchExactly);
    if (matches.size() != 1 || matches.front()->isHidden()) return false;
    auto* item = matches.front();
    item->setExpanded(true);
    int constructors = 0, fields = 0;
    QTreeWidgetItem* first = nullptr;
    for (int i = 0; i < item->childCount(); ++i) {
        auto* child = item->child(i);
        if (child->text(0).startsWith("catalog::Item::Item(")) ++constructors;
        if (child->text(0).startsWith("field_") && child->text(2) == "4") {
            ++fields;
            if (!first) first = child;
        }
    }
    if (constructors != 2 || fields != 2 || !first) return false;
    filter->setText(first->text(0));
    if (item->isHidden()) return false;
    uint64_t visited = 0;
    const auto connection = QObject::connect(ws, &Workspace::codeRequested, [&](uint64_t address) { visited = address; });
    emit tree->itemActivated(first, 0);
    QObject::disconnect(connection);
    const auto module = ws->process().mainModule();
    return module && visited >= module->base && visited < module->end();
}

static bool testDelphiClasses(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    for (const auto* key : {"DOLLYDBG_TEST_DELPHI_mingw", "DOLLYDBG_TEST_DELPHI_mingw32"}) {
        const auto file = qEnvironmentVariable(key);
        if (file.isEmpty()) continue;
        auto fail = [&](const QString& what) {
            std::fprintf(stderr, "\nClasses Delphi (%s) : %s\n", key, qPrintable(what));
            return false;
        };
        QString err;
        if (!ws || !ws->launch(file, &err)) return fail("lancement " + err);
        const auto closeGame = qScopeGuard([ws] { ws->closeProcess(); });
        emit ws->toolRequested(QStringLiteral("classes"));
        auto* panel = window.toolWidget("classes");
        auto* tree = panel->findChild<QTreeWidget*>("classes");
        auto* input = panel->findChild<QLineEdit*>("delphiObject");
        auto* filter = panel->findChild<QLineEdit*>("filter");
        auto* label = panel->findChild<QLabel*>("delphiHierarchy");
        if (!tree || !input || !label || !filter) return fail("panneau incomplet");
        QElapsedTimer timer;
        timer.start();
        while ((!ws->stopped() || !input->isVisible()) && timer.elapsed() < 15000)
            QApplication::processEvents(QEventLoop::AllEvents, 20);
        if (!ws->stopped() || !input->isVisible() || tree->topLevelItemCount() != 3)
            return fail(QString("classes détectées %1").arg(tree->topLevelItemCount()));
        const auto search = [&](const QString& address, const QString& unit) {
            input->setText(address);
            pressKey(input, Qt::Key_Return);
            auto* row = tree->currentItem();
            return row && !row->isHidden() && row->text(3) == unit && !row->text(4).isEmpty()
                   && label->isVisible() && label->text() == unit + ".TBook → TObject";
        };
        if (!search("delphiObject", "Models")) return fail("objet " + label->text());
        filter->setText("Models");
        const auto view = ws->resolve(QStringLiteral("delphiView"));
        const auto vmt = view ? ws->process().readPointer(*view) : std::nullopt;
        if (!vmt || !search(QString("0x%1").arg(*vmt, 0, 16), "Views") || !filter->text().isEmpty())
            return fail("VMT homonyme " + label->text());
        input->setText("0x1");
        pressKey(input, Qt::Key_Return);
        if (!label->isVisible() || label->text().isEmpty() || label->text().contains("TBook")) return fail("adresse inconnue");
    }
    return true;
}

static bool testDelayedImport(MainWindow& window)
{
    const auto file = qEnvironmentVariable("DOLLYDBG_TEST_DELAY_IMPORT");
    if (file.isEmpty()) return true;
    auto* ws = window.findChild<Workspace*>();
    auto fail = [](const QString& what) {
        std::fprintf(stderr, "\nImport différé : %s\n", qPrintable(what));
        return false;
    };
    auto waitFor = [](const std::function<bool()>& ok) {
        QElapsedTimer timer;
        timer.start();
        while (timer.elapsed() < 15000) {
            if (ok()) return true;
            QApplication::processEvents(QEventLoop::AllEvents, 20);
        }
        return false;
    };
    QString error;
    if (!ws || !ws->launch(file, &error)) return fail("lancement " + error);
    const auto closeGame = qScopeGuard([ws] { ws->closeProcess(); });
    if (!waitFor([&] { return ws->stopped() && !ws->analyses().isEmpty(); })) return fail("arrêt au point d’entrée");
    emit ws->toolRequested(QStringLiteral("imports"));
    auto* panel = window.toolWidget("imports");
    auto* view = panel->findChild<QTableView*>("imports");
    auto* filter = panel->findChild<QLineEdit*>("filter");
    if (!view || !filter || !view->isVisible()) return fail("panneau absent");
    panel->findChild<QTabBar*>("importsKind")->setCurrentIndex(0);
    filter->setText("GetFileVersionInfoSizeA");
    const auto clear = qScopeGuard([filter] { filter->clear(); });
    auto* model = view->model();
    auto address = [&] { return model->index(0, 3).data(Qt::UserRole).toULongLong(); };
    auto state = [&] { return model->index(0, 2).data().toString(); };
    const auto before = state();
    const auto stub = address();
    const auto afterLoad = ws->resolve(QStringLiteral("afterLoad"));
    if (!afterLoad || !stub || model->rowCount() != 1 || !before.contains("version.dll", Qt::CaseInsensitive))
        return fail("avant le premier appel " + before);
    ws->debugger()->runTo(*afterLoad);
    if (!waitFor([&] { return ws->stopped() && model->rowCount() == 1 && address() && address() != stub && state() != before; }))
        return fail("après le premier appel " + state());
    if (!state().contains("version.dll", Qt::CaseInsensitive) || !model->index(0, 2).data(Qt::ToolTipRole).toString().contains(state()))
        return fail("état absent de l’infobulle");
    return true;
}

// Panneaux Expressions, Imports et exports, Code source.
static bool testProgramPanels(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    const QString game = qEnvironmentVariable("TESTGAME");
    if (!ws || game.isEmpty()) return true;
    auto fail = [](const QString& what) {
        std::fprintf(stderr, "\nPanneaux du programme : %s\n", qPrintable(what));
        return false;
    };
    auto waitFor = [](const std::function<bool()>& ok) {
        QElapsedTimer t;
        t.start();
        bool done = false;
        while (!(done = ok()) && t.elapsed() < 6000) QApplication::processEvents(QEventLoop::AllEvents, 20);
        return done;
    };
    window.findChild<QButtonGroup*>()->button(MainWindow::PageDebug)->click();
    window.resize(1500, 900);
    QString err;
    if (!ws->launch(game, &err) || !waitFor([&] { return ws->stopped(); })) return fail("lancement : " + err);
    const auto closeGame = qScopeGuard([ws] { ws->closeProcess(); });
    auto* dbg = ws->debugger();
    auto regs = [&] { return dbg->registers(dbg->currentThread()).value_or(cm::CpuRegisters{}); };
    if (!waitFor([&] { return ws->resolve(QStringLiteral("takeDamage")).has_value(); })) return fail("takeDamage introuvable");
    // Le compilateur peut avoir fait de takeDamage une variante, et n'appeler qu'elle : la ligne qui écrit la vie, partout.
    // Pas la première ligne de la fonction : avec « endbr64 » (Ubuntu), c'est une accolade que la variante n'a pas.
    auto opening = ws->sources()->lineAt(*ws->resolve(QStringLiteral("takeDamage")));
    if (!opening) return fail("takeDamage sans ligne de source");
    const auto lines = ws->sources()->lineAddresses(opening->address, opening->file);
    uint32_t writes = 0;
    const auto text = ws->sources()->fileText(opening->file);
    for (size_t i = 0; i < text.size() && !writes; ++i)
        if (text[i].find("p->health -= amount") != std::string::npos) writes = static_cast<uint32_t>(i + 1);
    if (!lines.contains(writes)) return fail("ligne de takeDamage sans code");
    const std::vector<uint64_t> entries = lines.at(writes);
    auto reach = [&] {
        for (const uint64_t a : entries) ws->addBreakpoint(a, cm::WatchKind::Execute, 1, false);
        auto inside = [&] { return ws->stopped() && std::find(entries.begin(), entries.end(), regs().rip) != entries.end(); };
        dbg->resume();
        const bool ok = waitFor([&] {
            if (ws->stopped() && !inside()) dbg->resume();
            return inside();
        });
        for (const uint64_t a : entries) ws->toggleBreakpoint(a);
        return ok;
    };
    if (!reach()) return fail("pas d'arrêt dans takeDamage");

    // Expressions : registre, mémoire, variable globale avec son type, type choisi, erreur.
    emit ws->toolRequested(QStringLiteral("watches"));
    auto* watches = window.toolWidget("watches")->findChild<QTableWidget*>("watches");
    auto* input = window.toolWidget("watches")->findChild<QLineEdit*>("watchInput");
    if (!watches || !input || !watches->isVisible()) return fail("panneau Expressions absent");
    input->setText("g_world");
    pressKey(input, Qt::Key_Return);
    ws->addWatch("rdi", int(cm::ValueType::String));
    ws->addWatch("[rdi+10]", int(cm::ValueType::Int32));
    ws->addWatch("rip");
    ws->addWatch("g_stats");
    if (const WatchValue v = WatchEvaluator(*ws).evaluate("p->health"); !v.ok || v.text != "100") return fail("p->health : " + v.text);
    ws->addWatch("rien_de_tel");
    ws->addWatch("[rdi+10]", int(cm::ValueType::Int32)); // doublon
    auto value = [&](int row) { return watches->rowCount() > row ? watches->item(row, 1)->text() : QString(); };
    if (watches->rowCount() != 6) return fail(QString("%1 expressions au lieu de 6").arg(watches->rowCount()));
    if (!value(0).contains("level = 1") || !watches->item(0, 2)->text().contains("World")) return fail("g_world : " + value(0) + " / " + watches->item(0, 2)->text());
    if (value(1) != "\"Heros\"") return fail("rdi en texte : " + value(1));
    if (value(2) != "100") return fail("vie : " + value(2));
    if (!value(3).contains("takeDamage")) return fail("rip : " + value(3));
    if (!value(4).startsWith("{0, ")) return fail("g_stats : " + value(4));
    if (value(5).isEmpty() || watches->item(5, 1)->foreground().color() == theme::code::Changed) return fail("symbole inconnu : " + value(5));
    // Passage suivant dans takeDamage : la vie a changé, pas le nom.
    const uint64_t here = regs().rip;
    dbg->stepOver();
    if (!waitFor([&] { return ws->stopped() && regs().rip != here; }) || !reach()) return fail("pas de second passage dans takeDamage");
    if (!waitFor([&] { return value(2) == "93"; })) return fail("vie au second passage : " + value(2));
    if (watches->item(1, 1)->foreground().color() == theme::code::Changed) return fail("nom signalé à tort");
    // Enregistrées avec la session.
    if (!ws->saveSession(&err)) return fail("session : " + err);
    QFile session(ws->sessionPath());
    if (!session.open(QIODevice::ReadOnly)) return fail("session absente");
    const QJsonArray saved = QJsonDocument::fromJson(session.readAll()).object().value("watches").toArray();
    if (saved.size() != 6 || saved[2].toObject().value("expression").toString() != "[rdi+10]" || saved[2].toObject().value("type").toString() != "int32")
        return fail("expressions de la session");
    watches->selectRow(5);
    pressKey(watches, Qt::Key_Delete);
    if (watches->rowCount() != 5 || ws->watches().size() != 5) return fail("expression non retirée");

    // Code source : la ligne de l'instruction courante, un point d'arrêt par la marge, le CPU qui suit un clic.
    emit ws->toolRequested(QStringLiteral("source"));
    QWidget* source = window.toolWidget("source");
    auto* code = source->findChild<QPlainTextEdit*>("sourceText");
    auto* margin = source->findChild<QWidget*>("sourceMargin");
    if (!code || !margin || !waitFor([&] { return code->isVisible(); })) return fail("code source absent : " + source->findChild<QLabel*>("sourceMessage")->text());
    auto lineText = [&] { return code->textCursor().block().text(); };
    if (!lineText().contains("p->health -= amount")) return fail("ligne courante : " + lineText());
    // F10 : la ligne suivante, que le panneau montre.
    auto* nextLine = window.findChild<QAction*>("nextLine");
    if (!nextLine || !nextLine->isEnabled()) return fail("action « Ligne de source suivante » absente");
    nextLine->trigger();
    if (!waitFor([&] { return ws->stopped() && !lineText().contains("p->health -= amount"); })) return fail("F10 : toujours " + lineText());
    const int target = code->document()->find("p->health = 100;").blockNumber();
    if (target < 0) return fail("ligne du test absente");
    auto click = [&](QWidget* w, int line) {
        code->setTextCursor(QTextCursor(code->document()->findBlockByNumber(line)));
        code->ensureCursorVisible();
        QApplication::processEvents();
        clickAt(w, QPoint(6, code->cursorRect().center().y()));
    };
    auto breaks = [&] {
        QList<uint64_t> list;
        for (const cm::Breakpoint& b : dbg->breakpoints())
            if (b.kind == cm::WatchKind::Execute) list << b.address;
        return list;
    };
    // Laissés dans la session du programme par les tests précédents.
    for (const uint64_t a : breaks()) ws->toggleBreakpoint(a);
    click(margin, target);
    if (breaks().isEmpty()) return fail("pas de point d'arrêt posé par la marge");
    for (const uint64_t a : breaks())
        if (const auto at = ws->sources()->lineAt(a); !at || int(at->line) != target + 1) return fail(QString("point d'arrêt à la ligne %1 au lieu de %2").arg(at ? int(at->line) : 0).arg(target + 1));
    auto* cpu = window.toolWidget("cpu")->findChild<DisasmView*>();
    if (!breaks().contains(cpu->selection())) return fail("le CPU ne montre pas la ligne choisie");
    if (const QString dir = qEnvironmentVariable("DOLLYDBG_GRAB"); !dir.isEmpty()) {
        waitFor([t = QElapsedTimer(), started = false]() mutable {
            if (!started) t.start(), started = true;
            return t.elapsed() > 400;
        });
        window.grab().save(dir + "/source.png");
    }
    click(margin, target);
    if (!breaks().isEmpty()) return fail("point d'arrêt non retiré par la marge");
    // Sources déplacées : même fin de chemin, autre dossier.
    QTemporaryDir moved;
    QDir(moved.path()).mkpath("projet/examples");
    QFile copy(moved.path() + "/projet/examples/perdu.cpp");
    if (!copy.open(QIODevice::WriteOnly) || copy.write("un\ndeux\n") < 0) return fail("copie");
    copy.close();
    if (!ws->sources()->fileText("/ancien/projet/examples/perdu.cpp").empty()) return fail("fichier absent lu");
    if (ws->relocateSource("/ancien/projet/examples/perdu.cpp", "/tmp/autre.cpp")) return fail("autre fichier accepté");
    if (!ws->relocateSource("/ancien/projet/examples/perdu.cpp", copy.fileName())) return fail("dossier refusé");
    if (ws->sources()->fileText("/ancien/projet/examples/perdu.cpp").size() != 2 || !code->isVisible()) return fail("source déplacé non relu");
    if (QSettings().value("sources/folders").toStringList() != QStringList{"/ancien\t" + moved.path()}) return fail("dossier : " + QSettings().value("sources/folders").toStringList().join('|'));

    // Imports : un clic pose un point d'arrêt à la vraie adresse, dans la bibliothèque.
    emit ws->toolRequested(QStringLiteral("imports"));
    QWidget* panel = window.toolWidget("imports");
    auto* imports = panel->findChild<QTableView*>("imports");
    auto* filter = panel->findChild<QLineEdit*>("filter");
    if (!imports || !waitFor([&] { return imports->isVisible() && imports->model()->rowCount() > 5; })) return fail("imports absents");
    filter->setText("getpid");
    if (imports->model()->rowCount() != 1) return fail(QString("%1 import(s) getpid").arg(imports->model()->rowCount()));
    const QModelIndex dot = imports->model()->index(0, 0);
    const uint64_t getpid = dot.siblingAtColumn(3).data(Qt::UserRole).toULongLong();
    const auto library = ws->process().moduleAt(getpid);
    if (!library || !QString::fromStdString(library->name).startsWith("libc")) return fail("adresse de getpid : " + dot.siblingAtColumn(3).data().toString());
    clickAt(imports->viewport(), imports->visualRect(dot).center());
    if (breaks() != QList<uint64_t>{getpid} || dot.data().toString() != QStringLiteral("●")) return fail("point d'arrêt sur getpid");
    if (const QString dir = qEnvironmentVariable("DOLLYDBG_GRAB"); !dir.isEmpty()) {
        filter->clear();
        QApplication::processEvents();
        window.grab().save(dir + "/imports.png");
        filter->setText("getpid");
    }
    clickAt(imports->viewport(), imports->visualRect(dot).center());
    if (!breaks().isEmpty()) return fail("point d'arrêt de getpid non retiré");
    auto* modules = panel->findChild<QComboBox*>("importsModule");
    modules->setCurrentIndex(modules->findText(QString::fromStdString(library->name)));
    panel->findChild<QTabBar*>("importsKind")->setCurrentIndex(1);
    filter->setText("getpid");
    bool exported = false;
    for (int row = 0; row < imports->model()->rowCount(); ++row) exported |= imports->model()->index(row, 3).data(Qt::UserRole).toULongLong() == getpid;
    if (!exported) return fail("getpid absent des exports de la libc");
    filter->clear();
    return true;
}

static bool testProgramStudy(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    const QString game = qEnvironmentVariable("TESTGAME");
    if (!ws || game.isEmpty()) return true;
    auto fail = [](const QString& message) {
        std::fprintf(stderr, "\nÉtude Ghidra : %s\n", qPrintable(message));
        return false;
    };
    auto waitFor = [](const std::function<bool()>& ok) {
        QElapsedTimer timer;
        timer.start();
        while (timer.elapsed() < 8000) {
            if (ok()) return true;
            QApplication::processEvents(QEventLoop::AllEvents, 20);
        }
        return false;
    };
    QTemporaryDir dir;
    if (!dir.isValid() || !QDir(dir.path()).mkdir("support")) return fail("dossier temporaire");
    QFile fake(dir.filePath("support/analyzeHeadless"));
    if (!fake.open(QIODevice::WriteOnly)) return fail("lanceur");
    fake.write(R"PY(#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
assert "-readOnly" in sys.argv and "DollyDbgProgramStudy.java" in sys.argv
root = Path(os.environ["GHIDRA_INSTALL_DIR"])
if (root / "wait").exists():
    (root / "started").touch()
    time.sleep(30)
offset = int((root / "offset").read_text())
with open(sys.argv[-1], "w") as out:
    json.dump(dict(format="ELF", language="x86_64", analysis_timed_out=True, library_sample=["libc.so"],
        import_sample=["puts"], function_count=3, local_thunk_count=1, index=[
        dict(id="#1", qualified_name="FUN_1", generated_name=True, body_bytes=100, module_offset=-1),
        dict(id="#2", qualified_name="tally", body_bytes=9, prototype="int tally(int)", module_offset=offset),
        dict(id="#3", qualified_name="puts", thunk=True, body_bytes=20)]), out)
)PY");
    fake.close();
    if (!fake.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner)) return fail("permissions");
    const auto oldDir = qgetenv("GHIDRA_INSTALL_DIR"), oldOff = qgetenv("DOLLYDBG_AI_NOGHIDRA");
    const auto restore = qScopeGuard([&] {
        oldDir.isNull() ? qunsetenv("GHIDRA_INSTALL_DIR") : qputenv("GHIDRA_INSTALL_DIR", oldDir);
        oldOff.isNull() ? qunsetenv("DOLLYDBG_AI_NOGHIDRA") : qputenv("DOLLYDBG_AI_NOGHIDRA", oldOff);
    });
    qputenv("GHIDRA_INSTALL_DIR", dir.path().toUtf8());
    qputenv("DOLLYDBG_AI_NOGHIDRA", "1");
    QString error;
    if (!ws->launch(game, &error)) return fail("lancement " + error);
    const auto closeGame = qScopeGuard([ws] { ws->closeProcess(); });
    if (!waitFor([&] { return ws->stopped() && !ws->analyses().empty(); })) return fail("arrêt au point d’entrée");
    const auto tally = ws->resolve(QStringLiteral("tally")).value_or(0);
    if (!tally) return fail("tally");
    QFile offset(dir.filePath("offset"));
    if (!offset.open(QIODevice::WriteOnly)) return fail("adresse");
    offset.write(QByteArray::number(qulonglong(tally - ws->process().mainModule()->base)));
    offset.close();

    emit ws->toolRequested(QStringLiteral("programstudy"));
    auto* panel = window.toolWidget("programstudy");
    if (!panel) return fail("panneau absent");
    auto* action = panel->findChild<QPushButton*>("studyAction");
    auto* status = panel->findChild<QLabel*>("studyStatus");
    auto* overview = panel->findChild<QPlainTextEdit*>("studyOverview");
    auto* view = panel->findChild<QTreeView*>("studyFunctions");
    auto* filter = panel->findChild<QLineEdit*>("filter");
    if (!action || !status || !overview || !view || !filter || !view->isVisible()) return fail("panneau incomplet");
    auto* rows = view->model();
    action->click();
    if (!status->text().contains("GHIDRA_INSTALL_DIR") || rows->rowCount()) return fail("installation absente");
    qunsetenv("DOLLYDBG_AI_NOGHIDRA");
    action->click();
    if (!waitFor([&] { return rows->rowCount() == 3; })) return fail("rapport " + status->text());
    if (!status->text().contains("part", Qt::CaseInsensitive) || !overview->toPlainText().contains("libc.so")
        || !overview->toPlainText().contains("puts") || ws->programStudy().report.isEmpty()) return fail("résumé incomplet");
    Assistant assistant(*ws);
    const auto cached = QJsonDocument::fromJson(assistant.callTool("ghidra_program", {{"function", "#2"}}).toUtf8()).object();
    if (!cached.value("cache_hit").toBool() || cached.value("match_count").toInt() != 1) return fail("cache partagé");
    view->sortByColumn(2, Qt::AscendingOrder);
    if (rows->index(0, 0).data() != "#2" || rows->index(2, 0).data() != "#1") return fail("tri des tailles");
    uint64_t visited = 0;
    const auto connection = QObject::connect(ws, &Workspace::codeRequested, [&](uint64_t address) { visited = address; });
    const auto disconnect = qScopeGuard([&] { QObject::disconnect(connection); });
    emit view->activated(rows->index(2, 1));
    if (visited) return fail("adresse invalide");
    filter->setText("INT TALLY");
    if (rows->rowCount() != 1 || rows->index(0, 1).data() != "tally") return fail("filtrage du prototype");
    view->setCurrentIndex(rows->index(0, 1));
    pressKey(view, Qt::Key_Return);
    if (visited != tally) return fail("navigation vers le CPU");

    if (!QFile(dir.filePath("wait")).open(QIODevice::WriteOnly)) return fail("attente");
    const auto started = dir.filePath("started");
    for (bool close : {false, true}) {
        action->click();
        if (!waitFor([&] { return QFile::exists(started); })) return fail("relance " + status->text());
        QFile::remove(started);
        if (close) ws->closeProcess();
        else {
            action->click();
            if (rows->rowCount() != 1 || ws->programStudy().report.isEmpty()) return fail("annulation");
        }
    }
    if (action->isEnabled() || rows->rowCount() || !overview->toPlainText().isEmpty() || !ws->programStudy().report.isEmpty())
        return fail("rapport conservé après fermeture");
    return true;
}

static const char* kFakeGhidra = R"PY(#!/usr/bin/env python3
import json, os, socket, sys
project, args = sys.argv[1], sys.argv[3:]
with open(os.environ["FAKE_LOG"], "a") as log: print(args[0], file=log)
if "/." in project or os.environ.get("FAKE_FAILS"):
    print("ERROR Path element starting with '.' is not permitted")
    sys.exit(1)
if args[0] == "-import": sys.exit(0)
s = socket.socket(socket.AF_UNIX)
s.connect(args[-1])
f = s.makefile("rw")
def say(o): print(json.dumps(o), file=f, flush=True)
say({"ready": True})
tally, stats = int(os.environ["FAKE_TALLY"], 16), int(os.environ["FAKE_STATS"], 16)
for line in f:
    at = int(line, 16)
    if not tally <= at < tally + 0xA0:
        say({"request": line.strip(), "error": "no function"})
        continue
    word = lambda text, kind=8, **more: dict(s=text, k=kind, **more)
    say({"start": tally, "name": "FUN_%08x" % tally, "ranges": [[tally, tally + 0x9F]], "lines": [
        {"indent": 0, "tokens": []},
        {"indent": 0, "tokens": [word("void", 2), word(" "), word("FUN_%08x" % tally, 3, f=True), word("("), word("uint", 2), word(" "),
                                 word("param_1", 6, v=True, t="uint"), word(")")]},
        {"indent": 2, "tokens": [word("switch", 0, a=tally + 5), word("("), word("param_1", 6, a=tally + 5, v=True, t="uint"), word(")")]},
        {"indent": 4, "tokens": [word("DAT_%08x" % stats, 7, a=tally + 0x50, to=stats), word(" = "), word("1", 5, a=tally + 0x50)]},
        {"indent": 2, "tokens": [word("return", 0, a=tally + 0x30), word(";")]}]})
)PY";

static bool testDecompiler(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    const QString game = qEnvironmentVariable("TESTGAME");
    if (!ws || game.isEmpty()) return true;
    auto fail = [](const QString& what) {
        std::fprintf(stderr, "\nDécompilateur : %s\n", qPrintable(what));
        return false;
    };
    auto waitFor = [](const std::function<bool()>& ok, int limit = 8000) {
        QElapsedTimer t;
        t.start();
        bool done = false; // une seule lecture : l\'état peut changer juste après
        while (!(done = ok()) && t.elapsed() < limit) QApplication::processEvents(QEventLoop::AllEvents, 20);
        return done;
    };
    QTemporaryDir dir;
    QDir(dir.path()).mkpath("fake/support");
    QDir(dir.path()).mkpath(".cache");
    QFile fake(dir.filePath("fake/support/analyzeHeadless"));
    if (!fake.open(QIODevice::WriteOnly) || fake.write(kFakeGhidra) < 0) return fail("faux Ghidra");
    fake.close();
    fake.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    const QByteArray oldCache = qgetenv("XDG_CACHE_HOME"), oldInstall = qgetenv("GHIDRA_INSTALL_DIR"), oldOff = qgetenv("DOLLYDBG_AI_NOGHIDRA");
    auto restore = [](const char* name, const QByteArray& value) { value.isNull() ? qunsetenv(name) : qputenv(name, value); };
    const auto environment = qScopeGuard([&] {
        restore("XDG_CACHE_HOME", oldCache);
        restore("GHIDRA_INSTALL_DIR", oldInstall);
        restore("DOLLYDBG_AI_NOGHIDRA", oldOff);
        for (const char* name : {"FAKE_LOG", "FAKE_TALLY", "FAKE_STATS", "FAKE_FAILS"}) qunsetenv(name);
    });
    qputenv("XDG_CACHE_HOME", dir.filePath(".cache").toUtf8());
    qputenv("GHIDRA_INSTALL_DIR", dir.filePath("fake").toUtf8());
    qunsetenv("DOLLYDBG_AI_NOGHIDRA");
    qputenv("FAKE_LOG", dir.filePath("log").toUtf8());
    qputenv("FAKE_FAILS", "1");

    window.findChild<QButtonGroup*>()->button(MainWindow::PageDebug)->click();
    window.resize(1500, 900);
    auto* tool = qobject_cast<DecompilerTool*>(window.toolWidget("decompiler"));
    if (!tool) return fail("panneau absent");
    auto* text = tool->findChild<QPlainTextEdit*>("decompilerText");
    auto* message = tool->findChild<QLabel*>("decompilerMessage");
    auto* action = tool->findChild<QPushButton*>("decompilerAction");
    auto* view = window.toolWidget("cpu")->findChild<DisasmView*>();
    auto* dbg = ws->debugger();
    uint64_t tally = 0, base = 0;
    QString error;
    auto launch = [&] {
        if (!ws->launch(game, &error) || !waitFor([&] { return ws->stopped() && ws->resolve(QStringLiteral("tally")); })) return false;
        tally = *ws->resolve(QStringLiteral("tally"));
        base = ws->process().mainModule()->base;
        qputenv("FAKE_TALLY", QByteArray::number(qulonglong(tally - base), 16));
        qputenv("FAKE_STATS", QByteArray::number(qulonglong(*ws->resolve(QStringLiteral("g_stats")) - base), 16));
        return waitFor([&] {
            const auto r = dbg->registers(dbg->currentThread());
            if (ws->stopped() && r && r->rip == tally) return true;
            if (ws->stopped()) dbg->runTo(tally);
            return false;
        });
    };
    if (!launch()) return fail("lancement : " + error);
    const auto close = qScopeGuard([&] {
        ws->setLabel(*ws->resolve(QStringLiteral("g_stats")), {});
        tool->rename({QStringLiteral("param_1"), DecompiledToken::Parameter, {}, {}, false, true, {}, {}, -1}, {});
        ws->closeProcess();
        if (auto* d = window.findChild<ads::CDockManager*>()->findDockWidget("decompiler")) d->toggleView(false);
    });

    // Moteur intégré : rien à installer, le code vient de la mémoire, les noms et les types des informations de débogage.
    // Code source déjà ouvert à côté du CPU : le décompilateur le rejoint en onglet, sans rétrécir encore le CPU.
    emit ws->toolRequested(QStringLiteral("source"));
    QApplication::processEvents();
    const int cpuWidth = window.toolWidget("cpu")->width();
    emit ws->toolRequested(QStringLiteral("decompiler"));
    auto shows = [&](const char* what) { return waitFor([&] { return text->isVisible() && text->toPlainText().contains(QLatin1String(what)); }); };
    if (!shows("g_stats[6] = g_stats[6] * 2 + 1;")) return fail("moteur intégré : " + message->text() + text->toPlainText());
    if (!text->toPlainText().startsWith("void tally(uint kind)") || !text->toPlainText().contains("switch(kind)")) return fail("signature intégrée : " + text->toPlainText());
    if (tool->width() < 300 || !window.toolWidget("cpu")->isVisible() || std::abs(window.toolWidget("cpu")->width() - cpuWidth) > 20)
        return fail(QString("panneau mal placé : largeur %1, CPU %2 puis %3").arg(tool->width()).arg(cpuWidth).arg(window.toolWidget("cpu")->width()));
    auto found = [&](const char* word) {
        const DecompiledToken* t = tool->tokenAt(text->toPlainText().indexOf(QLatin1String(word)));
        return t ? *t : DecompiledToken{};
    };
    const DecompiledToken stats = found("g_stats[6]");
    if (!stats.target || base + *stats.target != *ws->resolve(QStringLiteral("g_stats"))) return fail("cible de la variable globale");
    const uint64_t damage = *ws->resolve(QStringLiteral("takeDamage"));
    const auto types = qScopeGuard([&] {
        ws->setProgramTypes({});
        ws->setTypeAt(damage, {});
        ws->setTypeAt(*ws->resolve(QStringLiteral("g_stats")), {});
    });
    const auto kind = found("kind)");
    if (!kind.local || !tool->tooltip(kind).contains("= <b>0</b>")) return fail("valeur du paramètre : " + tool->tooltip(kind));
    const auto globalTip = tool->tooltip(stats);
    if (!globalTip.contains("= <b>{0, 0, 0, 0, 0, 0, 0, 0}</b>")) return fail("valeur du tableau : " + globalTip);
    tool->rename(kind, "choix");
    if (!tool->tooltip(kind).contains("<b>choix</b> = <b>0</b>")) return fail("paramètre renommé : " + tool->tooltip(kind));
    tool->rename(kind, {});
    // Types écrits par l'utilisateur : déclarations, donnée, et structure déduite de l'usage d'un pointeur.
    ws->setProgramTypes(QStringLiteral("enum Genre { Un = 1, Deux }; // commentaire ; avec un point-virgule\nstruct Comptes { unsigned int premiers[3]; uint32_t suite, autres[3]; };\n"
                                       "struct Faux { Inconnu x; };"));
    tool->setType(stats, QStringLiteral("struct Comptes"));
    if (!shows("g_stats.autres[2]") || !shows("g_stats.suite")) return fail("structure de l'utilisateur : " + text->toPlainText());
    QuickDecompiler quick(*ws);
    const QJsonObject refused = quick.check(tally, {{"types", "struct A { int a; };\nstruct B {\n Inconnu x; };"}});
    if (refused.value("error") != QStringLiteral("unknown|Inconnu") || refused.value("line").toInt() != 2) return fail("type inconnu : " + refused.value("error").toString());
    const QJsonObject sizes = quick.check(tally, {{"types", "typedef struct { char a; double b; short c; } S; union U { S s[2]; char *t; }; typedef unsigned long long Grand; int f(S *s, ...);"}});
    if (sizes.contains("error") || QJsonDocument(sizes.value("defined").toArray()).toJson(QJsonDocument::Compact) != "[[\"S\",24],[\"U\",48],[\"Grand\",8]]")
        return fail("tailles : " + QString::fromUtf8(QJsonDocument(sizes).toJson()));
    for (const auto& [type, size, error] : {std::tuple{"struct Comptes *", 8, ""}, {"unsigned char", 4, "size|1|4"}, {"Genre", 4, ""}, {"int[8]", 32, ""}, {"short[2][3]", 12, ""}, {"code *", 8, ""},
                                           {"int (*)(int, char *)", 8, ""}, {"int (", 4, "syntax|int ("}})
        if (const QString e = quick.check(tally, {{"type", type}, {"size", size}}).value("error").toString(); e != QLatin1String(error)) return fail(QStringLiteral("type %1 : %2").arg(type, e));
    ws->setProgramTypes(ws->programTypes().section(QStringLiteral("struct Faux"), 0, 0));
    emit ws->codeRequested(damage);
    if (!shows("p->health")) return fail("structure du programme : " + text->toPlainText());
    if (tool->tooltip(found("p->health")).contains("= <b>")) return fail("valeur d'une autre fonction");
    if (const QString e = tool->makeStructure(found("p->health"), QStringLiteral("Blesse")); !e.isEmpty()) return fail("structure déduite : " + e);
    if (!ws->programTypes().contains("int field_10;") || !shows("Blesse *p") || !shows("p->field_10")) return fail("structure déduite : " + ws->programTypes() + text->toPlainText());
    ws->setTypeAt(damage, {});
    if (!shows("p->health")) return fail("type oublié : " + text->toPlainText());
    // Le moteur s'arrête : il est relancé. Une adresse sans code compris n'arrête rien.
    for (QProcess* engine : tool->findChildren<QProcess*>()) engine->kill();
    emit ws->codeRequested(tally);
    if (!shows("switch(kind)")) return fail("moteur non relancé : " + message->text());
    ws->setTypeAt(*ws->resolve(QStringLiteral("g_stats")), {});
    if (!shows("g_stats[6]")) return fail("donnée sans type : " + text->toPlainText());
    const QString direct = quick.at(*ws->resolve(QStringLiteral("main"))).text();
    if (!direct.contains("\"[%s] Vie: %d  Mana: %.1f  XP: %.2f  Or: %lld\\n\"") || !direct.contains("->name,")) return fail("format de printf : " + direct);

    // Ghidra installé. Échec : expliqué, avec de quoi recommencer.
    auto* full = tool->findChild<QToolButton*>("decompilerFull");
    const auto embedded = qScopeGuard([&] { full->setChecked(false); });
    full->setChecked(true);
    if (!waitFor([&] { return message->isVisible() && message->text().contains("not permitted"); })) return fail("échec non expliqué : " + message->text());
    qunsetenv("FAKE_FAILS");
    action->click();
    if (!waitFor([&] { return text->isVisible() && text->toPlainText().contains("switch"); })) return fail("rien de décompilé : " + message->text());

    // Noms de DollyDbg à la place de ceux que Ghidra invente.
    if (!text->toPlainText().startsWith("void tally(uint param_1)")) return fail("signature : " + text->toPlainText());
    if (!text->toPlainText().contains("    g_stats = 1")) return fail("variable globale : " + text->toPlainText());
    if (text->extraSelections().isEmpty() || text->extraSelections().first().cursor.blockNumber() != 0) return fail("instruction courante non signalée");

    // Le C et le CPU se suivent.
    text->setTextCursor(QTextCursor(text->document()->findBlockByNumber(3)));
    if (view->selection() != tally + 0x30) return fail("le CPU ne suit pas le code C");
    emit ws->codeRevealRequested(tally + 0x57);
    if (text->textCursor().blockNumber() != 2) return fail("le code C ne suit pas le CPU");

    // Renommages : variable locale et globale, retrouvés à la session suivante ; l'analyse n'est pas refaite.
    auto token = [&](const char* word) { return *tool->tokenAt(text->toPlainText().indexOf(QLatin1String(word)) + 1); };
    tool->rename(token("param_1"), QStringLiteral("genre"));
    tool->rename(token("g_stats"), QStringLiteral("compteurs"));
    if (!text->toPlainText().contains("switch(genre)") || !text->toPlainText().contains("compteurs = 1")) return fail("renommage : " + text->toPlainText());
    const QString declared = ws->programTypes(), ownPrototype = QStringLiteral("void tally(Genre kind)");
    ws->setTypeAt(tally, ownPrototype);
    ws->setLocalType(tally, QStringLiteral("s:register:0:0"), QStringLiteral("int"));
    ws->closeProcess();
    if (!waitFor([&] { return message->isVisible(); })) return fail("code montré sans programme");
    if (!launch()) return fail("relance : " + error);
    if (declared.isEmpty() || ws->programTypes() != declared || ws->typeAt(tally) != ownPrototype || ws->localTypes(tally).value(QStringLiteral("s:register:0:0")) != "int")
        return fail("types perdus à la session suivante");
    if (const QString own = quick.at(tally).text(); !own.contains("tally(Genre kind)") || !own.contains("case Deux:")) return fail("énumération : " + own);
    ws->setTypeAt(tally, {});
    ws->setLocalType(tally, QStringLiteral("s:register:0:0"), {});
    if (!waitFor([&] { return text->isVisible() && text->toPlainText().contains("switch(genre)"); })) return fail("noms perdus : " + text->toPlainText());
    QFile log(dir.filePath("log"));
    if (!log.open(QIODevice::ReadOnly) || log.readAll() != "-import\n-import\n-process\n-process\n") return fail("analyse refaite");

    // Hors de toute fonction.
    emit ws->codeRequested(base + 0x1000);
    if (!waitFor([&] { return message->isVisible() && !action->isVisible(); })) return fail("adresse sans fonction");

    const QByteArray real = qgetenv("DOLLYDBG_TEST_GHIDRA");
    if (real.isEmpty()) return true;
    ws->closeProcess();
    QDir(dir.filePath(".cache")).removeRecursively();
    qputenv("GHIDRA_INSTALL_DIR", real);
    if (!launch()) return fail("relance pour Ghidra : " + error);
    if (!waitFor([&] { return text->isVisible() && text->toPlainText().contains("case 6:"); }, 60000)) return fail("Ghidra : " + message->text() + text->toPlainText());
    if (!text->toPlainText().contains("compteurs[") && !text->toPlainText().contains("g_stats[")) return fail("Ghidra, globales : " + text->toPlainText());
    return true;
}
#else
static bool testDecompiler(MainWindow&) { return true; } // Ghidra n'est piloté que sous Linux
#endif

static bool testOtherPages(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    const QString game = qEnvironmentVariable("TESTGAME");
    if (!ws || game.isEmpty()) return true;
    auto fail = [](const QString& what) {
        std::fprintf(stderr, "\nAutres pages : %s\n", qPrintable(what));
        return false;
    };
    auto waitFor = [](const std::function<bool()>& ok) {
        QElapsedTimer t;
        t.start();
        bool done = false; // une seule lecture : l\'état peut changer juste après
        while (!(done = ok()) && t.elapsed() < 6000) QApplication::processEvents(QEventLoop::AllEvents, 20);
        return done;
    };
    auto* pages = window.findChild<QButtonGroup*>();
    auto show = [&](int page) {
        pages->button(page)->click();
        QApplication::processEvents();
    };
    window.resize(1280, 760);
    auto grabPanel = [&](QWidget* panel, const QString& file) {
        if (const auto dir = qEnvironmentVariable("DOLLYDBG_GRAB"); !dir.isEmpty()) panel->grab().save(dir + "/" + file + ".png");
    };
    ws->table()->clear();

    show(MainWindow::PageCheat);
    auto* scanner = window.toolWidget("scanner");
    auto* cheat = window.toolWidget("cheattable")->findChild<QTableView*>();
    if (!scanner || !cheat) return fail("recherche ou table absente");
    auto hint = [](QAbstractItemView* view) {
        auto* label = view->viewport()->findChild<QLabel*>();
        return label && label->isVisible() ? label->text() : QString();
    };
    if (!waitFor([&] { return !hint(cheat).isEmpty(); })) return fail("table vide sans explication");
    if (scanner->findChild<QProgressBar*>()->isVisible()) return fail("barre de progression montrée sans scan");
    auto* area = scanner->findChild<QScrollArea*>();
    if (area->widget()->width() > area->viewport()->width()) return fail("formulaire de recherche coupé");

    show(MainWindow::PageHex);
    auto* openFile = window.toolWidget("hexfiles")->findChild<QPushButton*>("HexOpenFile");
    if (!openFile) return fail("pas de bouton pour ouvrir un fichier");

    show(MainWindow::PageMemory);
    QString err;
    if (!ws->launch(game, &err) || !waitFor([&] { return ws->stopped(); })) return fail("lancement : " + err);
    const auto closeGame = qScopeGuard([ws] {
        ws->closeProcess();
        ws->table()->clear();
    });
    const auto tally = [&] { return ws->resolve(QStringLiteral("tally")); };
    if (!waitFor([&] { return tally().has_value(); })) return fail("tally introuvable");
    auto* registers = window.toolWidget("registers")->findChild<QTableWidget*>();
    if (!waitFor([&] { return ws->stopped() && registers->rowCount() >= 18; })) return fail("pas d'arrêt au point d'entrée");
    if (!ws->addBreakpoint(*tally(), cm::WatchKind::Execute, 1, false)) return fail("point d'arrêt sur tally");
    auto* dbg = ws->debugger();
    dbg->resume();
    auto inTally = [&] {
        if (!ws->stopped()) return false;
        const auto r = dbg->registers(dbg->currentThread());
        if (r && r->rip == *tally()) return true;
        dbg->resume(); // arrêt au point d'entrée
        return false;
    };
    if (!waitFor(inTally)) return fail("pas d'arrêt dans tally");
    dbg->removeBreakpoint(dbg->breakpointAt(*tally())); // sinon reposé au prochain lancement, dans un autre test

#ifdef Q_OS_LINUX
    emit ws->toolRequested(QStringLiteral("heap"));
    auto* heap = window.toolWidget("heap");
    auto* blocks = heap->findChild<QTableView*>();
    auto* filter = heap->findChild<QComboBox*>();
    const auto world = ws->resolve(QStringLiteral("g_world"));
    const auto object = world ? ws->process().readPointer(*world) : std::nullopt;
    if (!object || !blocks || !filter || !waitFor([&] { return blocks->model()->rowCount() >= 3; }))
        return fail("tas principal absent");
    const auto blockOfWorld = [&] {
        for (int i = 0; i < blocks->model()->rowCount(); ++i) {
            const auto idx = blocks->model()->index(i, 0);
            if (idx.data(Qt::UserRole).toULongLong() == *object) return idx;
        }
        return QModelIndex();
    };
    filter->setCurrentIndex(1);
    if (!blockOfWorld().isValid()) return fail("bloc de World absent du tas");
    blocks->sortByColumn(1, Qt::DescendingOrder);
    for (int r = 1; r < blocks->model()->rowCount(); ++r)
        if (blocks->model()->index(r - 1, 1).data().toULongLong() < blocks->model()->index(r, 1).data().toULongLong())
            return fail("tri des tailles du tas");
    emit blocks->activated(blockOfWorld());
    if (window.toolWidget("hex")->findChild<HexEditor*>()->cursor() != *object) return fail("bloc de World dans l'hexa");
    filter->setCurrentIndex(2);
    if (!blocks->model()->rowCount() || blockOfWorld().isValid()) return fail("filtre des blocs libres");
    filter->setCurrentIndex(0);
    grabPanel(heap, "tas");
    emit ws->toolRequested(QStringLiteral("memorymap"));
#endif
    // Deux relevés de la même plage. Changements adjacents, dernier octet, nouvelle référence et retour à l'hexa.
    emit ws->toolRequested(QStringLiteral("memorydiff"));
    auto* diff = window.toolWidget("memorydiff");
    auto* edit = diff->findChild<QLineEdit*>("snapshotAddress");
    auto* selection = diff->findChild<QToolButton*>("snapshotSelection");
    auto* a = diff->findChild<QPushButton*>("snapshotBefore");
    auto* b = diff->findChild<QPushButton*>("snapshotAfter");
    auto* promote = diff->findChild<QPushButton*>("snapshotPromote");
    auto* reset = diff->findChild<QToolButton*>("snapshotReset");
    auto* table = diff->findChild<QTableView*>();
    auto* editor = window.toolWidget("hex")->findChild<HexEditor*>();
    const auto stats = ws->resolve(QStringLiteral("g_stats"));
    if (!edit || !selection || !a || !b || !promote || !reset || !table || !editor || !stats) return fail("comparaison mémoire incomplète");
    edit->setText("0xFFFFFFFFFFFFFFF0");
    a->click();
    if (b->isEnabled()) return fail("plage invalide acceptée");
    edit->setText("0x1");
    a->click();
    if (b->isEnabled()) return fail("plage illisible acceptée");
    editor->selectRange(*stats, *stats + 32);
    selection->click();
    if (diff->findChild<QSpinBox*>()->value() != 32 || ws->resolve(edit->text()) != stats) return fail("sélection mémoire");
    a->click();
    b->click();
    auto* changes = table->model();
    if (edit->isEnabled() || !promote->isEnabled() || changes->rowCount()) return fail("relevés identiques");
    std::vector<uint8_t> original(32);
    if (!ws->process().readExact(*stats, original.data(), original.size())) return fail("lecture de g_stats");
    auto restore = qScopeGuard([&] { ws->process().write(*stats, original); });
    auto bytes = original;
    for (int i : {0, 1, 31}) bytes[i] ^= 0xff;
    if (!ws->process().write(*stats, bytes)) return fail("modification de g_stats");
    b->click();
    if (changes->rowCount() != 2 || changes->index(0, 1).data().toInt() != 2 || changes->index(1, 1).data().toInt() != 1 ||
        changes->index(0, 2).data() == changes->index(0, 3).data()) return fail("différences mémoire");
    grabPanel(diff, "comparaison-memoire");
    emit table->activated(changes->index(0, 2));
    if (editor->selectionBegin() != *stats || editor->selectionEnd() != *stats + 2) return fail("retour à l'hexa");
    promote->click();
    b->click();
    if (changes->rowCount() || !promote->isEnabled()) return fail("nouvelle référence");
    bytes[31] ^= 0xff;
    if (!ws->process().write(*stats, bytes)) return fail("changement du dernier octet");
    b->click();
    if (changes->rowCount() != 1 || changes->index(0, 1).data().toInt() != 1 ||
        changes->index(0, 0).data().toString() != QString::fromStdString(cm::hexAddress(*stats + 31)) ||
        diff->findChild<QLabel*>()->text() != QObject::tr("1 octet modifié sur %1. Double-cliquez pour le voir dans l'hexa.").arg(32))
        return fail("différence isolée en fin de plage");
    reset->click();
    if (!a->isEnabled() || b->isEnabled() || promote->isEnabled()) return fail("effacement des relevés");
    if (!ws->process().write(*stats, original)) return fail("restauration de g_stats");
    restore.dismiss();

    auto* map = window.toolWidget("memorymap")->findChild<QTableWidget*>();
    auto mapHas = [&](const char* name) {
        for (int r = 0; r < map->rowCount(); ++r)
            if (map->item(r, 4)->text().contains(QLatin1String(name))) return true;
        return false;
    };
    if (!waitFor([&] { return mapHas("libc.so"); })) return fail("la carte mémoire ignore les bibliothèques chargées après l'ouverture");
    for (int r = 1; r < map->rowCount(); ++r)
        if (map->item(r - 1, 0)->data(Qt::UserRole).toULongLong() > map->item(r, 0)->data(Qt::UserRole).toULongLong())
            return fail("carte mémoire dans le désordre");
    map->sortByColumn(2, Qt::AscendingOrder);
    for (int r = 1; r < map->rowCount(); ++r)
        if (map->item(r - 1, 2)->data(Qt::UserRole).toULongLong() > map->item(r, 2)->data(Qt::UserRole).toULongLong())
            return fail("tailles triées comme du texte");
    map->sortByColumn(0, Qt::AscendingOrder);

    show(MainWindow::PageAnalysis);
    auto* graph = window.toolWidget("graph")->findChild<QGraphicsView*>();
    if (!graph || !waitFor([&] { return !graph->scene()->items().isEmpty(); })) return fail("graphe vide en arrivant sur la page, programme arrêté");
    auto* functions = window.toolWidget("functions")->findChild<QTreeView*>();
    if (!waitFor([&] { return functions->model()->rowCount() > 0; })) return fail("liste des fonctions vide");
    const QModelIndex first = functions->model()->index(0, 0);
    if (!first.data().toString().startsWith('+') || !first.data(Qt::ToolTipRole).toString().startsWith(QLatin1String("testgame+")))
        return fail("adresse de fonction : " + first.data().toString() + " / " + first.data(Qt::ToolTipRole).toString());
    auto columnsFit = [&] {
        auto* h = functions->header();
        return h->length() <= functions->viewport()->width();
    };
    if (!waitFor(columnsFit)) return fail(QStringLiteral("colonnes Taille et Appels hors du cadre : %1 sur %2").arg(functions->header()->length()).arg(functions->viewport()->width()));

    // Le traceur est facultatif. Le clic droit prépare la liste sans démarrer la trace.
    auto* openTrace = window.findChild<QAction*>("openCallTrace");
    auto* trace = window.toolWidget("calltrace");
    if (bool(openTrace) != bool(trace)) return fail("menu du traceur incohérent");
    if (!trace && !QCoreApplication::arguments().contains("--no-plugins") &&
        QFileInfo::exists(QCoreApplication::applicationDirPath() + "/plugins/dd_calltrace.so")) return fail("traceur absent");
    if (trace) {
        auto* names = trace->findChild<QLineEdit*>("callTraceFunctions");
        if (!names || openTrace->shortcut() != QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_T)) return fail("raccourci du traceur");
        openTrace->trigger();
        if (!waitFor([&] { return trace->isVisible(); }) || trace->window() != &window) return fail("traceur non ancré par le menu");
        emit ws->toolRequested(QStringLiteral("functions"));
        functions->scrollTo(first);
        bool triggered = false;
        QTimer popup;
        popup.setSingleShot(true);
        QObject::connect(&popup, &QTimer::timeout, functions, [&] {
            auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
            if (!menu) return;
            auto* add = menu->findChild<QAction*>("addToCallTrace");
            menu->close();
            if (add) {
                triggered = true;
                add->trigger();
            }
        });
        popup.start(0);
        emit functions->customContextMenuRequested(functions->visualRect(first).center());
        const auto address = first.data(Qt::UserRole).toULongLong();
        const QString target = QStringLiteral("0x%1").arg(address, 0, 16);
        if (!triggered || !address || !trace->isVisible() || !names->isEnabled() || names->text() != target)
            return fail("fonction non proposée dans le traceur");
        names->setText("main");
        emit ws->callTraceRequested(address);
        emit ws->callTraceRequested(address);
        if (names->text() != "main " + target) return fail("sélection du traceur perdue ou doublée");
        names->clear();
        emit ws->toolRequested(QStringLiteral("functions"));
        window.activateWindow(); // le menu contextuel hors écran peut laisser la fenêtre inactive
    }

    // Les appels de main vers tally, puis les appelants dans l'autre sens. Une seule branche se développe.
    const auto main = ws->resolve(QStringLiteral("main"));
    if (!main) return fail("main introuvable");
    emit ws->callTreeRequested(*main);
    auto* calls = window.toolWidget("calltree");
    auto* tree = calls->findChild<QTreeWidget*>();
    auto* direction = calls->findChild<QComboBox*>();
    if (!tree || !direction || !tree->isVisible() || tree->topLevelItemCount() != 1) return fail("arbre des appels absent");
    auto childAt = [](QTreeWidgetItem* parent, uint64_t address) -> QTreeWidgetItem* {
        for (int i = 0; i < parent->childCount(); ++i)
            if (parent->child(i)->data(0, Qt::UserRole).toULongLong() == address) return parent->child(i);
        return nullptr;
    };
    auto* root = tree->topLevelItem(0);
    auto* toTally = childAt(root, *tally());
    if (!toTally) return fail("tally absent des appels de main");
    bool nested = false;
    for (int i = 0; i < root->childCount(); ++i) {
        auto* child = root->child(i);
        if (child->childIndicatorPolicy() != QTreeWidgetItem::ShowIndicator) continue;
        if (child->childCount()) return fail("arbre développé à l'avance");
        child->setExpanded(true);
        const int n = child->childCount();
        child->setExpanded(false);
        child->setExpanded(true);
        if (!n || n != child->childCount()) return fail("branche vide ou doublée");
        nested = true;
        break;
    }
    if (!nested) return fail("aucun deuxième niveau d'appels");
    grabPanel(calls, "arbre-appels");
    emit tree->itemActivated(toTally, 0);
    if (ws->codeCursor() != *tally()) return fail("navigation vers tally");
    emit ws->callTreeRequested(*tally() + 1);
    direction->setCurrentIndex(1);
    if (tree->topLevelItemCount() != 1 || !childAt(tree->topLevelItem(0), *main)) return fail("appelant de tally absent");
    direction->setCurrentIndex(0);
    emit ws->toolRequested(QStringLiteral("functions"));

    show(MainWindow::PageLab);
    auto* function = window.toolWidget("lab")->findChild<QLineEdit*>("LabFunction");
    if (!waitFor([&] { return !function->text().isEmpty(); })) return fail("Labo : fonction du CPU non proposée");
    function->setText("main");
    show(MainWindow::PageCheat);
    show(MainWindow::PageLab);
    for (int i = 0; i < 10; ++i) QApplication::processEvents(QEventLoop::AllEvents, 10);
    if (function->text() != QLatin1String("main")) return fail("Labo : fonction choisie remplacée");
    function->clear();

    // Table d'exemple : ses adresses doivent suivre le programme livré avec elle.
    show(MainWindow::PageCheat);
    if (!ws->table()->load(QFileInfo(QStringLiteral(__FILE__)).path() + "/../examples/testgame.cmt", &err)) return fail("table d'exemple : " + err);
    auto valueOf = [&](int row) { return ws->table()->index(row, CheatTableModel::ColValue).data().toString(); };
    if (!waitFor([&] { return valueOf(4).contains(QLatin1String("Heros")); })) return fail("table d'exemple : nom du héros = " + valueOf(4));
    bool number = false;
    const int health = valueOf(0).toInt(&number);
    if (!number || health < 0 || health > 100) return fail("table d'exemple : vie = " + valueOf(0));
    auto* cheatHeader = cheat->horizontalHeader();
    if (cheatHeader->length() > cheat->viewport()->width()) return fail("colonne Valeur de la table hors du cadre");
    if (!hint(cheat).isEmpty()) return fail("explication gardée sur une table remplie");
    std::printf("Autres pages : listes à jour, graphe et Labo prêts à l'arrivée, table d'exemple juste.\n");
    return true;
}

static bool testDebugPage(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    const QString game = qEnvironmentVariable("TESTGAME");
    if (!ws || game.isEmpty()) return true;
    auto fail = [](const QString& what) {
        std::fprintf(stderr, "\nPage Débogage : %s\n", qPrintable(what));
        return false;
    };
    auto waitFor = [](const std::function<bool()>& ok) {
        QElapsedTimer t;
        t.start();
        bool done = false; // une seule lecture : l\'état peut changer juste après
        while (!(done = ok()) && t.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 20);
        return done;
    };
    auto* pages = window.findChild<QButtonGroup*>();
    if (!pages) return fail("pages introuvables");
    pages->button(MainWindow::PageDebug)->click();
    window.resize(1280, 760);

    QWidget* cpu = window.toolWidget("cpu");
    auto* welcome = cpu->findChild<QWidget*>("cpuWelcome");
    auto* fault = cpu->findChild<QWidget*>("faultBanner");
    auto* go = cpu->findChild<QPushButton*>("faultGoto");
    if (!welcome || !fault || !go) return fail("accueil ou bandeau absent");
    if (!waitFor([&] { return welcome->isVisible(); })) return fail("accueil caché sans programme");

    // Un onglet a son titre entier, ou son icône seule ; le courant garde son titre, tous ont leur nom en infobulle.
    auto* docks = window.findChild<ads::CDockManager*>(); // les panneaux cachés ne sont pas des enfants de la fenêtre
    auto tabsReadable = [&](QString* why) {
        for (const char* id : {"breakpoints", "threads", "log", "console", "assistant", "output", "stack", "callstack", "locals", "notes"}) {
            auto* dock = docks->findDockWidget(QString::fromLatin1(id));
            auto* title = dock ? dock->tabWidget()->findChild<QLabel*>("dockWidgetTabLabel") : nullptr;
            *why = QString::fromLatin1(id);
            if (title)
                *why += QStringLiteral(" (courant %1, titre %2, %3 px sur %4)").arg(dock->isCurrentTab()).arg(title->isHidden() ? "caché" : "montré").arg(title->width()).arg(title->sizeHint().width());
            if (!title) *why += dock ? " (sans titre)" : " (panneau absent)";
            if (!title || title->toolTip().isEmpty()) return false;
            if (title->isHidden() ? dock->isCurrentTab() : title->width() < title->sizeHint().width()) return false;
        }
        return true;
    };
    QString why;
    if (!waitFor([&] { return tabsReadable(&why); })) return fail("onglet illisible : " + why);
    auto* threads = docks->findDockWidget("threads");
    threads->setAsCurrentTab();
    if (!waitFor([&] { return tabsReadable(&why); })) return fail("onglet illisible après un changement : " + why);

    QString err;
    if (!ws->launch(game, &err) || !waitFor([&] { return ws->stopped(); })) return fail("lancement : " + err);
    const auto closeGame = qScopeGuard([ws] { ws->closeProcess(); });
    // Le programme est d'abord arrêté sans événement, puis repart vers son point d'entrée : c'est ce second arrêt qui compte.
    auto* registers = window.toolWidget("registers");
    auto* table = registers->findChild<QTableWidget*>();
    if (!waitFor([&] { return ws->stopped() && table->rowCount() >= 18; })) return fail("registres vides au point d'entrée");
    if (welcome->isVisible() || fault->isVisible()) return fail("accueil ou bandeau montré à tort");
    window.activateWindow(); // un dialogue d'un test précédent a pu la laisser inactive
    if (!waitFor([&] { return window.isActiveWindow(); })) return fail("fenêtre inactive");
    if (!checkPanelCycle(cpu, cpu->findChild<DisasmView*>())) return fail("Ctrl+Tab depuis le code");

    auto* dbg = ws->debugger();
    const auto main = ws->resolve(QStringLiteral("main"));
    if (!main || !ws->addBreakpoint(*main, cm::WatchKind::Execute, 1, false)) return fail("point d'arrêt sur main");
    auto* points = window.toolWidget("breakpoints")->findChild<QTableWidget*>();
    if (!points || points->rowCount() != 1 || points->item(0, 1)->text() != QLatin1String("main"))
        return fail("le point d'arrêt ne porte pas le nom de la fonction");

    if (table->item(0, 0)->text() != QLatin1String("RIP")) return fail("rip n'est pas en tête des registres");
    if (table->item(0, 1)->font().family() != theme::monospaceFont().family()) return fail("registres sans chasse fixe");
    const uint32_t tid = dbg->currentThread();
    auto setFlags = [&](uint64_t value) {
        auto r = dbg->registers(tid);
        r->rflags = value;
        const bool ok = dbg->setRegisters(tid, *r, nullptr);
        ws->refreshStopState();
        return ok;
    };
    auto lit = [&](const char* name) { return registers->findChild<QLabel*>(QStringLiteral("flag%1").arg(name))->property("on").toBool(); };
    // La calculatrice suit les changements sans que l'utilisateur ait à ressaisir la formule.
    auto* calc = window.toolWidget("calculator");
    if (calc) calc->findChild<QLineEdit*>("calcExpression")->setText("rflags & 1");
    if (!setFlags(0x246) || !lit("ZF") || lit("CF")) return fail("indicateurs : ZF allumé, CF éteint attendus");
    if (calc && calc->findChild<QLabel*>("calcDecimal")->text() != "0") return fail("calculatrice : CF éteint attendu");
    if (!setFlags(0x203) || lit("ZF") || !lit("CF")) return fail("indicateurs : CF allumé, ZF éteint attendus");
    if (calc) {
        if (calc->findChild<QLabel*>("calcDecimal")->text() != "1") return fail("calculatrice : CF allumé attendu");
        calc->findChild<QLineEdit*>("calcExpression")->clear();
    }

    // Saut dans le vide depuis main, comme un pointeur de fonction nul.
    const auto before = dbg->lastStop();
    dbg->resume();
    if (!waitFor([&] { return ws->stopped() && dbg->lastStop()->sequence != before->sequence; })) return fail("arrêt sur main");
    auto r = dbg->registers(dbg->currentThread());
    uint64_t call = 0;
    uint64_t at = *main;
    for (int i = 0; i < 400 && !call; ++i) {
        const auto ins = cm::disassembleOne(ws->process(), at);
        if (!ins) break;
        if (ins->isCall && ins->target) call = at;
        at = ins->end();
    }
    if (!r || !call) return fail("aucun appel dans main");
    const uint64_t slot = r->rsp - 64; // adresse de retour posée par l'appel
    r->rsp = slot;
    r->rip = 0;
    if (!ws->process().write(slot, &at, sizeof at) || !dbg->setRegisters(dbg->currentThread(), *r, nullptr)) return fail("préparation de la faute");
    dbg->resume();
    if (!waitFor([&] { return fault->isVisible(); })) return fail("pas de bandeau après la faute");
    if (!cpu->findChild<QLabel*>("faultText")->text().contains(QLatin1String("SIGSEGV")) || !go->isVisible() ||
        !go->text().endsWith(QLatin1String(" main")))
        return fail("bandeau : " + cpu->findChild<QLabel*>("faultText")->text() + " / " + go->text());
    go->click();
    if (cpu->findChild<DisasmView*>()->selection() != call) return fail("« Aller à main » ne montre pas l'appel");
    ws->closeProcess();
    if (!waitFor([&] { return welcome->isVisible() && !fault->isVisible(); })) return fail("retour à l'accueil");
    std::printf("Page Débogage : accueil, onglets, indicateurs, noms des points d'arrêt et bandeau d'erreur.\n");
    return true;
}

static bool testRestartAndClose(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    const QString game = qEnvironmentVariable("TESTGAME");
    if (!ws || game.isEmpty()) return true;
    auto fail = [](const char* what) {
        std::fprintf(stderr, "\nRelancer / terminer : %s\n", what);
        return false;
    };
    auto waitFor = [](const std::function<bool()>& ok) {
        QElapsedTimer t;
        t.start();
        bool done = false; // une seule lecture : l\'état peut changer juste après
        while (!(done = ok()) && t.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 20);
        return done;
    };
    auto gone = [](uint32_t pid) { return ::kill(static_cast<pid_t>(pid), 0) != 0 && errno == ESRCH; };
    QString err;
    if (!ws->launch(game, &err) || !waitFor([&] { return ws->stopped(); })) return fail("lancement");
    const auto main = ws->resolve(QStringLiteral("main"));
    const auto ins = main ? cm::disassembleOne(ws->process(), *main) : std::nullopt;
    if (!ins) return fail("main introuvable");
    const std::vector<uint8_t> nops(ins->bytes.size(), 0x90);
    QFile::remove(ws->sessionPath()); // fichier laissé par un test précédent : la preuve doit venir de ce patch
    if (!writeCodePatch(ws->process(), *ws->patches(), *main, nops, &err)) return fail("patch");
    ws->notifyPatchesChanged();
    // Enregistré au fil des modifications, sans attendre la fermeture (plantage de DollyDbg).
    const QString nopsHex = QString::fromLatin1(QByteArray(static_cast<qsizetype>(nops.size()), char(0x90)).toHex(' ').toUpper());
    auto sessionHasPatch = [&] {
        QFile f(ws->sessionPath());
        return f.open(QIODevice::ReadOnly) && QString::fromUtf8(f.readAll()).contains(nopsHex);
    };
    if (!waitFor(sessionHasPatch)) return fail("patch absent du fichier de session avant la fermeture");
    const uint32_t first = ws->process().pid();
    // Terminer sous le débogueur : la fin est vue par le moteur, la session se ferme après la mort du programme.
    ws->terminateProgram();
    if (!waitFor([&] { return !ws->isOpen(); }) || !waitFor([&] { return gone(first); })) return fail("Terminer n'a pas tué le programme");
    if (!ws->canRestart() || !ws->restart(&err) || !waitFor([&] { return ws->stopped(); })) return fail("Relancer");
    const uint32_t second = ws->process().pid();
    const auto main2 = ws->resolve(QStringLiteral("main")); // autre adresse de chargement (ASLR)
    const bool kept = std::any_of(ws->savedPatches().cbegin(), ws->savedPatches().cend(), [&](const Workspace::SavedPatch& p) {
        return main2 && ws->resolve(p.address) == *main2 && p.patched == QByteArray(static_cast<qsizetype>(nops.size()), char(0x90));
    });
    if (second == first || !kept) return fail("patch perdu à la fin du programme, ou même processus");
    // Relancer encore : l'instance en cours est tuée.
    if (!ws->restart(&err) || !waitFor([&] { return ws->stopped(); }) || !waitFor([&] { return gone(second); }))
        return fail("Relancer n'a pas tué l'instance précédente");
    // Fermer le processus : lancé ici, il est tué.
    const uint32_t third = ws->process().pid();
    ws->closeProcess();
    if (!waitFor([&] { return gone(third); })) return fail("Fermer n'a pas tué le programme lancé");
    return true;
}

static bool testCalculator(MainWindow& window)
{
    auto* panel = window.toolWidget("calculator");
    if (!panel) return QCoreApplication::arguments().contains("--no-plugins") ||
                        !QFileInfo::exists(QCoreApplication::applicationDirPath() + "/plugins/dd_calculator.so");
    auto* input = panel->findChild<QLineEdit*>("calcExpression");
    auto* width = panel->findChild<QComboBox*>("calcWidth");
    auto* base = panel->findChild<QComboBox*>("calcBase");
    auto* count = panel->findChild<QSpinBox*>("calcCount");
    auto* hex = panel->findChild<QLabel*>("calcHex");
    auto* signedValue = panel->findChild<QLabel*>("calcSigned");
    auto* error = panel->findChild<QLabel*>("calcError");
    auto* high = panel->findChild<QToolButton*>("calcBit7");
    auto* copy = panel->findChild<QToolButton*>("calcBinaryCopy");
    auto* history = panel->findChild<QToolButton*>("calcHistory");
    auto* equal = panel->findChild<QPushButton*>("calcEquals");
    auto key = [panel](const QString& name) { return panel->findChild<QPushButton*>("calcKey" + name); };
    if (!input || !width || !base || !count || !hex || !signedValue || !error || !high || !copy || !history || !equal ||
        !key("XOR") || !key("F") || !key("ROL") || !key("ROR") || !key("2")) return false;
    width->setCurrentIndex(width->findData(8));
    input->setText("80");
    if (hex->text() != "0x80" || signedValue->text() != "-128" || !high->isChecked()) return false;
    key("XOR")->click();
    key("F")->click();
    count->setValue(10);
    key("ROL")->click();
    if (hex->text() != "0x3E") return false;
    key("ROR")->click();
    if (hex->text() != "0x8F") return false;
    const auto formula = input->text();
    copy->click();
    if (QApplication::clipboard()->text() != "10001111") return false;
    high->click();
    if (hex->text() != "0x0F") return false;
    input->undo();
    if (input->text() != formula || hex->text() != "0x8F") return false;
    equal->click();
    if (!history->isEnabled() || input->selectedText() != formula) return false;
    key("2")->click();
    if (input->text() != "2") return false;
    base->setCurrentIndex(base->findData(2));
    if (key("2")->isEnabled() || !hex->text().isEmpty() || error->text().isEmpty()) return false;
    width->setCurrentIndex(width->findData(64));
    input->setText("1010");
    if (hex->text() != "0x000000000000000A") return false;
    history->menu()->aboutToShow();
    if (history->menu()->actions().size() < 3) return false;
    history->menu()->actions().first()->trigger();
    if (width->currentData().toInt() != 8 || base->currentData().toInt() != 16 || input->text() != formula) return false;
    history->menu()->actions().last()->trigger();
    width->setCurrentIndex(width->findData(64));
    input->setText("1/0");
    if (history->isEnabled() || error->text().isEmpty() || !hex->text().isEmpty()) return false;
    input->clear();
    count->setValue(1);
    return true;
}

static bool testLuaConsole(MainWindow& window)
{
    auto* panel = window.toolWidget("console");
    if (!panel) return false;
    auto* run = panel->findChild<QToolButton*>("runLua");
    auto* clear = panel->findChild<QToolButton*>("clearLuaOutput");
    auto* input = panel->findChild<QPlainTextEdit*>("luaInput");
    auto* output = panel->findChild<QPlainTextEdit*>("luaOutput");
    if (!input || !output || !run || !clear) return false;
    auto key = [input](Qt::Key k, Qt::KeyboardModifiers mods = Qt::NoModifier) {
        QKeyEvent press(QEvent::KeyPress, k, mods);
        QApplication::sendEvent(input, &press);
    };

    const QString script = QStringLiteral("local n = 6\nprint(n * 7)");
    input->setPlainText(script);
    auto cursor = input->document()->find("6");
    input->setTextCursor(cursor);
    run->click();
    if (input->toPlainText() != script || input->textCursor().selectedText() != "6" || output->toPlainText() != "42") return false;

    input->insertPlainText("5");
    key(Qt::Key_Up); // Première ligne en cours de modification.
    key(Qt::Key_Return, Qt::ControlModifier);
    if (input->toPlainText() != "local n = 5\nprint(n * 7)" || output->toPlainText() != "42\n35") return false;
    input->undo();
    if (input->toPlainText() != script) return false;

    const QString bad = QStringLiteral("error('test Lua', 0)");
    input->setPlainText(bad);
    key(Qt::Key_Return);
    if (input->toPlainText() != bad || output->toPlainText() != "42\n35\ntest Lua") return false;
    clear->click();
    if (!output->toPlainText().isEmpty() || input->toPlainText() != bad) return false;
    input->clear();
    key(Qt::Key_Up);
    if (input->toPlainText() != bad) return false;
    input->clear();
    return true;
}

static bool testLuaFiles(MainWindow& window)
{
    auto* panel = qobject_cast<ConsoleTool*>(window.toolWidget("console"));
    if (!panel) return false;
    auto* create = panel->findChild<QToolButton*>("newLua");
    auto* open = panel->findChild<QToolButton*>("openLua");
    auto* save = panel->findChild<QToolButton*>("saveLua");
    auto* run = panel->findChild<QToolButton*>("runLua");
    auto* input = panel->findChild<QPlainTextEdit*>("luaInput");
    auto* output = panel->findChild<QPlainTextEdit*>("luaOutput");
    QTemporaryDir dir;
    if (!dir.isValid() || !create || !open || !save || !run || !input || !output) return false;
    const bool nativeDisabled = QApplication::testAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    const auto restore = qScopeGuard([&] {
        QApplication::setAttribute(Qt::AA_DontUseNativeDialogs, nativeDisabled);
        // Hors écran, Qt ne rend pas toujours le focus à la fenêtre après la fermeture d'une boîte modale.
        window.activateWindow();
        QApplication::processEvents();
    });
    auto choose = [](const QString& name) {
        QTimer::singleShot(0, [name] {
            if (auto* dialog = qobject_cast<QFileDialog*>(QApplication::activeModalWidget())) {
                dialog->setDirectory(QFileInfo(name).absolutePath());
                dialog->selectFile(QFileInfo(name).fileName());
                static_cast<QDialog*>(dialog)->accept();
            }
        });
    };
    const QString script = QStringLiteral("-- essai\nprint('été')");
    const QString path = dir.filePath("essai.lua");
    input->setPlainText(script);
    choose(dir.filePath("essai"));
    save->click();
    QFile file(path);
    if (input->document()->isModified() || !file.open(QIODevice::ReadOnly) || file.readAll() != script.toUtf8()) return false;
    file.close();
    create->click();
    if (!input->toPlainText().isEmpty()) return false;
    choose(path);
    open->click();
    if (input->toPlainText() != script || !output->toPlainText().isEmpty()) return false;
    input->appendPlainText("print(123)");
    run->click();
    if (!input->document()->isModified() || output->toPlainText() != QStringLiteral("été\n123")) return false;
    QTimer::singleShot(0, [] {
        if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) box->button(QMessageBox::Cancel)->click();
    });
    if (panel->confirmClose() || !input->toPlainText().endsWith("print(123)")) return false;
    QKeyEvent key(QEvent::KeyPress, Qt::Key_S, Qt::ControlModifier);
    QApplication::sendEvent(input, &key);
    return !input->document()->isModified() && file.open(QIODevice::ReadOnly) && file.readAll() == input->toPlainText().toUtf8();
}

// Assistant piloté par un script (faux serveur Ollama) : ai.ask sans personne pour confirmer reçoit sa réponse au lieu
// d'attendre un accord (l'action est refusée au modèle) ; la relecture nomme la langue de la question ; ai.ask(…,
// {panel = true}) pose la question dans le panneau, où la demande d'accord apparaît et reçoit la réponse de onAction.
static bool testScriptAssistant(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    auto* panel = assistantPanel();
    auto* chat = panel ? panel->findChild<QTextBrowser*>("AssistantConversation") : nullptr;
    const QString game = qEnvironmentVariable("TESTGAME");
    if (!ws || !chat || game.isEmpty()) return true;
    auto fail = [](const QString& what) {
        std::fprintf(stderr, "\nAssistant piloté par Lua : %s\n", qPrintable(what));
        return false;
    };
    auto line = [](const QJsonObject& message) {
        return QJsonDocument(QJsonObject{{"message", message}, {"done", false}}).toJson(QJsonDocument::Compact) + '\n';
    };
    auto say = [&](const QString& text) { return line(QJsonObject{{"role", "assistant"}, {"content", text}}); };
    const QByteArray done = "{\"done\":true}\n";
    const QByteArray step = line(QJsonObject{{"role", "assistant"}, {"content", ""},
                                             {"tool_calls", QJsonArray{QJsonObject{{"function", QJsonObject{{"name", "step"},
                                                                                                         {"arguments", QJsonObject{{"kind", "over"}}}}}}}}}) + done;
    // Réponses dans l'ordre ; la relecture (« Before this answer is shown ») reçoit la réponse vérifiée.
    QList<QByteArray> replies = {step, say("Premier jet du script.") + done, step, say("Premier jet du panneau.") + done};
    QList<QByteArray> reviews;
    QTcpServer server;
    if (!server.listen(QHostAddress::LocalHost)) return fail("écoute");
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
            const QByteArray body = buffer->mid(head + 4);
            QByteArray reply;
            if (body.contains("Before this answer is shown")) {
                reviews << body;
                reply = say(reviews.size() == 1 ? "Réponse vérifiée du script." : "Réponse vérifiée du panneau.") + done;
            } else if (!replies.isEmpty()) {
                reply = replies.takeFirst();
            } else {
                reply = say("Hors scénario.") + done;
            }
            socket->write("HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n" + reply);
            socket->disconnectFromHost();
        });
        QObject::connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
    });
    Assistant::setServerUrl(QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort()));
    Assistant::setModel(QStringLiteral("faux"));
    auto waitFor = [](const std::function<bool()>& ok, int ms = 10000) {
        QElapsedTimer t;
        t.start();
        bool done = false; // une seule lecture : l\'état peut changer juste après
        while (!(done = ok()) && t.elapsed() < ms) QApplication::processEvents(QEventLoop::AllEvents, 20);
        return done;
    };
    QString err;
    if (!ws->launch(game, &err) || !waitFor([&] { return ws->stopped(); })) return fail("lancement de testgame");
    const auto closeGame = qScopeGuard([ws] { ws->closeProcess(); });
    QStringList out;
    LuaEngine lua(*ws);
    lua.output = [&](const QString& text, bool) { out << text; };
    auto answered = [&](const char* prefix) {
        return std::any_of(out.cbegin(), out.cend(), [prefix](const QString& l) { return l.startsWith(QLatin1String(prefix)); });
    };
    // Sans receveur des demandes d'accord : l'action est refusée au modèle, la réponse arrive (avant : attente sans fin).
    if (!lua.run(QStringLiteral("ai.ask('Que fait ce programme ?', function(r, e) print('SCRIPT:' .. tostring(r) .. '|' .. tostring(e)) end)")))
        return fail("ai.ask : " + out.join('\n'));
    if (!waitFor([&] { return answered("SCRIPT:"); })) return fail("pas de réponse à ai.ask : " + out.join('\n'));
    if (!out.contains(QStringLiteral("SCRIPT:Réponse vérifiée du script.|nil")) ||
        !std::any_of(out.cbegin(), out.cend(), [](const QString& l) { return l.contains(QLatin1String("ai.allowActions(true)")); }))
        return fail("réponse du script : " + out.join('\n'));
    // Relecture : la langue de la question est nommée (le modèle croyait sinon l'utilisateur anglophone).
    if (reviews.size() != 1 || !reviews[0].contains("Write the answer in French, the language of the user's original question"))
        return fail("consigne de langue absente de la relecture");
    // Dans le panneau : question, demande d'accord (refusée par onAction), réponse vérifiée.
    out.clear();
    if (!lua.run(QStringLiteral("ai.ask('Que fait main ?', function(r, e) print('PANNEAU:' .. tostring(r) .. '|' .. tostring(e)) end, "
                                "{panel = true, onAction = function(d) print('ACCORD:' .. d) return false end})")))
        return fail("ai.ask panneau : " + out.join('\n'));
    if (!waitFor([&] { return answered("PANNEAU:"); })) return fail("pas de réponse du panneau : " + out.join('\n'));
    const QString text = chat->toPlainText();
    if (!out.contains(QStringLiteral("PANNEAU:Réponse vérifiée du panneau.|nil")) || !answered("ACCORD:") ||
        !text.contains(QStringLiteral("> Que fait main ?")) || !text.contains(QObject::tr("action refusée")) ||
        !text.contains(QStringLiteral("Réponse vérifiée du panneau.")))
        return fail("panneau : " + out.join('\n') + "\n---\n" + text.right(600));
    if (!ws->stopped()) return fail("le programme a bougé malgré le refus");
    std::printf("Assistant piloté par Lua : réponse sans accord possible, langue nommée à la relecture, question et accord dans le panneau.\n");
    return true;
}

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
    QList<QByteArray> breakpointReplies;
    qsizetype heldRequest = script.size() + 1;
    QString partialReply = QStringLiteral("Texte de la première cible.");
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
            if (n == heldRequest) {
                // Une réponse dont la fin reste en attente pendant le changement de cible.
                socket->write("HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n" + say(partialReply));
                return;
            }
            if (!breakpointReplies.isEmpty())
                socket->write("HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n" + breakpointReplies.takeFirst());
            else if (n > script.size() + 1)
                socket->write("HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n" + say("Seconde cible.") + done);
            else if (n < script.size())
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
    if (requests.isEmpty()) return false;
    const auto offered = QJsonDocument::fromJson(requests.front()).object()["tools"].toArray();
    for (const auto& schema : offered) {
        const auto name = schema.toObject()["function"].toObject()["name"].toString();
        if (name == "thread_stacks" || name == "frame_variables" || name == "list_breakpoints") return false;
    }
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
    const auto followUp = QJsonDocument::fromJson(requests.last()).object()["messages"].toArray();
    int userTurns = 0, priorResults = 0;
    for (const auto& entry : followUp) {
        const auto m = entry.toObject();
        if (m["role"] == "user") ++userTurns;
        if (m["role"] == "tool") ++priorResults;
    }
    if (userTurns != 2 || priorResults != 2 || followUp.at(followUp.size() - 2).toObject()["content"] != "Réponse vérifiée.") return false;
    const QString game = qEnvironmentVariable("TESTGAME");
    if (game.isEmpty()) return true;
    QProcess first, second;
    first.start(game);
    second.start(game);
    if (!first.waitForStarted() || !second.waitForStarted() || !ws->openProcess(first.processId(), false, &error)) return false;
    assistant.ask(QStringLiteral("Question de la première cible"));
    QElapsedTimer timer;
    timer.start();
    while (!answer.contains("Texte de la première cible.") && timer.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 50);
    if (!answer.contains("Texte de la première cible.") || !assistant.busy()) return false;
    auto* panel = assistantPanel();
    if (!panel) return false;
    auto* chat = panel->findChild<QTextBrowser*>("AssistantConversation");
    auto* detail = panel->findChild<QTextBrowser*>("AssistantToolResult");
    if (!chat || !detail) return false;
    const QString listing = QStringLiteral("401ABC  ret");
    emit panel->findChild<Assistant*>()->toolCalled("disassemble", "{}", listing);
    const QUrl resultLink(chat->document()->lastBlock().begin().fragment().charFormat().anchorHref());
    emit chat->anchorClicked(resultLink);
    if (detail->isHidden() || detail->toPlainText() != listing) return false;
    const QUrl oldAddress(detail->document()->begin().begin().fragment().charFormat().anchorHref());
    if (oldAddress.scheme() != "cpu") return false;
    const qint64 nextPid = second.processId();
    if (!ws->openProcess(second.processId(), false, nullptr) || assistant.busy() || !finished ||
        error != Assistant::tr("Question interrompue par le changement de processus.")) return false;
    if (!detail->isHidden()) return false;
    emit chat->anchorClicked(resultLink);
    if (detail->isHidden() || detail->toPlainText() != listing) return false;
    bool navigated = false;
    const auto connection = QObject::connect(ws, &Workspace::codeRequested, [&](quint64) { navigated = true; });
    emit detail->anchorClicked(oldAddress);
    QObject::disconnect(connection);
    if (navigated) return false;
    finished = false;
    answer.clear();
    error.clear();
    assistant.ask(QStringLiteral("Question de la seconde cible"));
    const bool answered = wait();
    if (!answered || !error.isEmpty() || answer != QStringLiteral("Seconde cible.") || requests.size() != script.size() + 4) return false;
    const auto fresh = QJsonDocument::fromJson(requests[script.size() + 2]).object()["messages"].toArray();
    if (fresh.size() != 2 || fresh.first().toObject()["role"] != "system" ||
        !fresh.first().toObject()["content"].toString().contains(QStringLiteral("(pid %1,").arg(nextPid)) ||
        fresh.last().toObject()["content"] != QStringLiteral("Question de la seconde cible")) return false;
    if (!ws->attach(&error)) return false;
    ws->debugger()->pause();
    timer.restart();
    while (!ws->stopped() && timer.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 25);
    const auto main = ws->resolve("main");
    if (!ws->stopped() || !main || ws->debugger()->breakpointAt(*main)) return false;
    QJsonArray calls;
    const QString condition = QStringLiteral("rip != 0");
    for (const QJsonValue& value : QJsonArray{condition, condition, QString(), 123, "lua: true"}) {
        const QJsonObject args{{"address", "main"}, {"condition", value}};
        calls.append(QJsonObject{{"function", QJsonObject{{"name", "set_breakpoint"}, {"arguments", args}}}});
    }
    calls.append(QJsonObject{{"function", QJsonObject{{"name", "set_breakpoint"}, {"arguments", QJsonObject{{"address", "_start"}}}}}});
    breakpointReplies << line(QJsonObject{{"role", "assistant"}, {"tool_calls", calls}}) + done
                      << say("Vérifié.") + done << say("Vérifié.") + done;
    QStringList results;
    int confirmations = 0;
    const auto breakpointApproval = QObject::connect(&assistant, &Assistant::actionRequested, &assistant, [&](const QString&) {
        assistant.answerAction(++confirmations == 1);
    });
    QObject::connect(&assistant, &Assistant::toolCalled, &assistant, [&](const QString& name, const QString&, const QString& result) {
        if (name == "set_breakpoint") results << result;
    });
    assistant.ask("Pose un point d’arrêt conditionnel sur main.");
    const bool finishedBreakpoint = wait();
    const auto points = ws->debugger()->breakpoints();
    const int id = ws->debugger()->breakpointAt(*main);
    const QString prefix = QStringLiteral("breakpoint #%1").arg(id);
    const auto inventory = assistant.callTool("list_breakpoints", {{"id", id}});
    const auto rows = QJsonDocument::fromJson(inventory.toUtf8()).object()["breakpoints"].toArray();
    const auto row = rows.isEmpty() ? QJsonObject() : rows.first().toObject();
    const bool valid = finishedBreakpoint && error.isEmpty() && ws->stopped() && id && points.size() == 1 &&
        rows.size() == 1 && row["id"].toInt() == id && row["location"] == "main" &&
        row["breakpoint_address"].toString().toULongLong(nullptr, 16) == *main && row["current_condition"] == condition &&
        QJsonDocument::fromJson(assistant.callTool("list_breakpoints", {{"after_id", id}}).toUtf8()).object()["breakpoints"].toArray().isEmpty() &&
        row["at_stop_pc"].isBool() && !row["at_stop_pc"].toBool() &&
        assistant.callTool("list_breakpoints", {{"id", 1.5}}).startsWith("error:") &&
        points.front().condition == condition.toStdString() && confirmations == 2 && results.size() == 6 &&
        results[0].startsWith(prefix + " set") && results[1].startsWith(prefix + " already set") &&
        results[2].startsWith("error: " + prefix + " already exists") && results[3].startsWith("error: condition") &&
        results[4].startsWith("error: set_breakpoint") && results[5].startsWith("refused by the user");
    if (!valid) qCritical() << "Breakpoint dialogue" << error << confirmations << results << inventory;
    // apply_patch : des octets attendus faux sont refusés sans rien demander ; le patch confirmé va dans l'onglet Patchs,
    // avec un commentaire, et le code d'origine se restaure.
    {
        QObject::disconnect(breakpointApproval);
        QStringList prompts, patchResults;
        const auto patchApproval = QObject::connect(&assistant, &Assistant::actionRequested, &assistant, [&](const QString& text) {
            prompts << text;
            assistant.answerAction(true);
        });
        const auto patchResult = QObject::connect(&assistant, &Assistant::toolCalled, &assistant, [&](const QString& name, const QString&, const QString& r) {
            if (name == "apply_patch") patchResults << r;
        });
        uint8_t original[2] = {};
        ws->process().readExact(*main, original, 2);
        const QJsonArray patchCalls{
            QJsonObject{{"function", QJsonObject{{"name", "apply_patch"},
                                                 {"arguments", QJsonObject{{"address", "main"}, {"bytes", "90"}, {"expected", "CC CC"}, {"why", "x"}}}}}},
            QJsonObject{{"function", QJsonObject{{"name", "apply_patch"},
                                                 {"arguments", QJsonObject{{"address", "main"}, {"instructions", "nop"}, {"why", "toujours accepter"}}}}}}};
        breakpointReplies.clear();
        breakpointReplies << line(QJsonObject{{"role", "assistant"}, {"tool_calls", patchCalls}}) + done << say("Patché.") + done << say("Patché.") + done;
        assistant.ask("Patch le début de main.");
        const bool patched = wait();
        uint8_t now = 0;
        ws->process().readExact(*main, &now, 1);
        const bool listed = ws->patches()->size() == 1 && ws->patches()->begin()->first == *main;
        const bool ok = patched && patchResults.size() == 2 && patchResults[0].startsWith("error: the bytes at") && patchResults[1].startsWith("patch applied") &&
                        prompts.size() == 1 && prompts[0].contains(QStringLiteral("nop")) && now == 0x90 && listed && ws->stopped();
        QString restoreError;
        const bool restored = ws->restorePatch(*main, &restoreError, false);
        uint8_t back = 0;
        ws->process().readExact(*main, &back, 1);
        QObject::disconnect(patchApproval);
        QObject::disconnect(patchResult);
        if (!ok || !restored || back != original[0] || !ws->patches()->empty()) {
            qCritical() << "apply_patch" << patched << patchResults << prompts << now << listed << restored << restoreError;
            return false;
        }
    }
    // Un fichier peut être ouvert dans l'éditeur pendant un arrêt sur une autre cible.
    const QJsonObject selection{{"file", "module.o"}, {"section_offset", "0x12"}, {"file_offset", "0x52"},
                                {"bytes", "89 f8"}, {"instruction", "mov eax, edi"}, {"architecture", "x86-64"}};
    if (!assistant.selectElfInstruction(selection).isEmpty()) return false;
    const auto requestIndex = requests.size();
    breakpointReplies.clear();
    breakpointReplies << line(QJsonObject{{"role", "assistant"}, {"tool_calls", QJsonArray{calls.last()}}}) + done
                      << say("Copie de edi dans eax.") + say("\n<fun") + say("ction=elf_instruction>\n</function>\n</tool_call>") + done;
    assistant.ask("Explique cette instruction du fichier.");
    if (!wait() || requests.size() != requestIndex + 2 || confirmations != 2 || !ws->stopped()) return false;
    const auto submitted = QJsonDocument::fromJson(requests[requestIndex]).object();
    const auto submittedMessages = submitted["messages"].toArray();
    if (submittedMessages.size() < 2 || submittedMessages.last().toObject()["role"] != "user") return false;
    const auto evidence = submittedMessages.at(submittedMessages.size() - 2).toObject();
    if (!submitted["tools"].toArray().isEmpty() || evidence["tool_name"] != "elf_instruction" ||
        QJsonDocument::fromJson(evidence["content"].toString().toUtf8()).object() != selection ||
        !requests.last().contains("captured offline ELF instruction") || answer.trimmed() != "Copie de edi dans eax.") return false;
    breakpointReplies << say("Les octets sont 89 f8.") + say("<tool_") + say("call>") + done;
    assistant.ask("Quels sont les octets ?");
    if (!wait() || requests.size() != requestIndex + 3 || answer.trimmed() != "Les octets sont 89 f8.") return false;
    heldRequest = requests.size();
    partialReply = QStringLiteral("Lecture de la sélection en cours.");
    assistant.ask("Quels octets sont visibles ?");
    timer.restart();
    while (!answer.contains(partialReply) && timer.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 25);
    if (!answer.contains(partialReply) || !assistant.busy()) return false;
    assistant.markElfSourceChanged();
    if (!wait() || assistant.busy() || !assistant.offline() || !ws->stopped() ||
        error != Assistant::tr("Le document ELF a changé pendant la réponse. La lecture en cours a été interrompue.")) return false;
    error.clear();
    assistant.clear();
    if (id) ws->debugger()->removeBreakpoint(id);
    QObject::disconnect(breakpointApproval);
    const QJsonObject step{{"function", QJsonObject{{"name", "step"}, {"arguments", QJsonObject{{"kind", "into"}}}}}};
    QStringList stepResults, prompts;
    QObject::connect(&assistant, &Assistant::toolCalled, &assistant, [&](const QString& name, const QString&, const QString& result) {
        if (name == "step") stepResults << result;
    });
    QObject::connect(&assistant, &Assistant::actionRequested, &assistant, [&](const QString& prompt) { prompts << prompt; });
    auto awaitPrompt = [&] {
        timer.restart();
        while (prompts.isEmpty() && timer.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 25);
        return !prompts.isEmpty();
    };
    auto* debugger = ws->debugger();
    const auto start = debugger->lastStop();
    if (!start) return false;
    breakpointReplies << line(QJsonObject{{"role", "assistant"}, {"tool_calls", QJsonArray{step, step}}}) + done;
    assistant.ask("Fais un pas.");
    if (!awaitPrompt()) return false;
    debugger->stepInto(); // l'utilisateur avance alors que la confirmation est encore ouverte
    timer.restart();
    std::optional<cm::StopEvent> manualStop;
    while (timer.elapsed() < 5000) {
        QApplication::processEvents(QEventLoop::AllEvents, 25);
        manualStop = debugger->lastStop();
        if (manualStop && manualStop->sequence > start->sequence && ws->stopped()) break;
    }
    if (!manualStop || manualStop->sequence != start->sequence + 1) return false;
    assistant.answerAction(true);
    if (!wait() || error != Assistant::tr("L’arrêt ou le thread sélectionné a changé. La demande a été annulée.") ||
        prompts.size() != 1 || stepResults.size() != 2 || !stepResults[0].startsWith("cancelled:") ||
        stepResults[1] != stepResults[0] || assistant.busy()) return false;

    assistant.clear();
    prompts.clear();
    stepResults.clear();
    error.clear();
    const auto thread = debugger->currentThread();
    const auto before = debugger->registers(thread);
    if (!before) return false;
    const QJsonObject invalid{{"function", QJsonObject{{"name", "step"}, {"arguments", QJsonObject{{"kind", 42}}}}}};
    breakpointReplies << line(QJsonObject{{"role", "assistant"}, {"tool_calls", QJsonArray{invalid, step}}}) + done
                      << say("Un pas effectué.") + done
                      << line(QJsonObject{{"role", "assistant"}, {"tool_calls", QJsonArray{step}}}) + done
                      << say("Un pas effectué.") + done;
    assistant.ask("Exécute un seul pas entrant.");
    if (!awaitPrompt() || !prompts.first().contains(QString::number(before->rip, 16), Qt::CaseInsensitive)) return false;
    assistant.answerAction(true);
    if (!wait() || !error.isEmpty() || prompts.size() != 1 || stepResults.size() != 3 || !stepResults[0].startsWith("error: kind") ||
        !stepResults[2].startsWith("not run: verify") ||
        assistant.busy() || !ws->stopped()) return false;
    const auto after = debugger->lastStop();
    const auto registers = after ? debugger->registers(after->threadId) : std::nullopt;
    const QString marker = QStringLiteral("\nstep observation: ");
    const auto idx = stepResults[1].indexOf(marker);
    if (idx < 0 || !after || !registers || after->sequence != manualStop->sequence + 1) return false;
    const auto observation = QJsonDocument::fromJson(stepResults[1].mid(idx + marker.size()).toUtf8()).object();
    if (observation["kind"] != "into" || observation["stop_reason"] != "step" || observation.contains("signal_code") ||
        observation.contains("breakpoint_id") || observation["from_thread"].toInteger() != thread ||
        observation["from_pc"].toString().toULongLong(nullptr, 16) != before->rip ||
        observation["stop_thread"].toInteger() != after->threadId ||
        observation["stop_pc"].toString().toULongLong(nullptr, 16) != registers->rip || registers->rip != after->address) return false;
    if (debugger->registersAtStop(manualStop->sequence, thread) || !observation["changed_registers"].isObject()) return false;
    const bool code64 = ws->process().codeIs64(before->rip);
    const QStringList names = code64 ? QStringLiteral("rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rflags").split(' ')
                                     : QStringLiteral("eax ebx ecx edx esi edi ebp esp eflags").split(' ');
    const auto previousValues = cm::registerSymbols(*before);
    const auto currentValues = cm::registerSymbols(*registers);
    QJsonObject expectedChanges;
    for (const auto& name : names) {
        const auto key = name.toStdString();
        const auto from = previousValues.at(key), to = currentValues.at(key);
        if (from != to)
            expectedChanges.insert(name, QJsonObject{{"before", "0x" + QString::number(from, 16).toUpper()},
                                                    {"after", "0x" + QString::number(to, 16).toUpper()}});
    }
    if (observation["changed_registers"].toObject() != expectedChanges) {
        qCritical() << "Registres du pas" << observation << expectedChanges;
        return false;
    }
    // L'accord arrive dans le même tour de la boucle Qt que le pas manuel, avant la notification de l'arrêt.
    assistant.clear();
    prompts.clear();
    stepResults.clear();
    breakpointReplies << line(QJsonObject{{"role", "assistant"}, {"tool_calls", QJsonArray{step}}}) + done;
    assistant.ask("Fais un pas.");
    if (!awaitPrompt()) return false;
    debugger->stepInto();
    assistant.answerAction(true);
    if (!wait() || error.isEmpty() || stepResults.size() != 1 || !stepResults.front().startsWith("cancelled:")) return false;
    timer.restart();
    while (!debugger->matchesStop(after->sequence + 1, after->threadId, {}) && timer.elapsed() < 5000)
        QApplication::processEvents(QEventLoop::AllEvents, 25);
    if (!debugger->matchesStop(after->sequence + 1, after->threadId, {})) return false;
    const bool restored = testRestoreAction(*ws, [&](const QJsonObject& args) {
        const QJsonObject call{{"function", QJsonObject{{"name", "restore_current_instruction"}, {"arguments", args}}}};
        breakpointReplies = {line(QJsonObject{{"role", "assistant"}, {"tool_calls", QJsonArray{call}}}) + done,
                             say("Terminé.") + done, say("Terminé.") + done};
    });
    ws->closeProcess();
    first.kill();
    second.kill();
    first.waitForFinished();
    second.waitForFinished();
    auto checkFixture = [&](const char* entry, auto exercise) {
        const QString path = qEnvironmentVariable((QByteArray("DOLLYDBG_TEST_") + entry).constData());
        if (path.isEmpty()) return true;
        if (!ws->launch(path, &error)) return false;
        const auto pid = ws->process().pid();
        const auto cleanup = qScopeGuard([&] {
            if (!ws->isOpen() || ws->process().pid() != pid) return;
            ::kill(pid, SIGKILL);
            ws->closeProcess();
        });
        timer.restart();
        while ((!ws->stopped() || !debugger->lastStop()) && timer.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 25);
        const auto origin = debugger->lastStop();
        if (!ws->stopped() || !origin || ws->resolve(entry) != origin->address) return false;
        if (!exercise(*origin)) return false;
        const auto pending = assistant.pendingConfirmation();
        if (::kill(pid, SIGKILL) != 0) return false;
        timer.restart();
        while (ws->isOpen() && timer.elapsed() < 3000) QApplication::processEvents(QEventLoop::AllEvents, 25);
        const auto ended = debugger->lastStop();
        if (ws->isOpen() || debugger->attached() || !ended || ended->reason != cm::StopReason::Exited ||
            assistant.busy() || assistant.pendingConfirmation()) {
            std::fprintf(stderr, "La fin de %s pendant un arrêt n’a pas fermé la session.\n", entry);
            return false;
        }
        if (pending) {
            const auto count = stepResults.size();
            assistant.answerAction(true, pending);
            if (assistant.busy() || stepResults.size() != count ||
                error != Assistant::tr("Question interrompue par le changement de processus.")) return false;
        }
        return true;
    };
    auto confirmedStep = [&](const QString& request, const QString& kind = QStringLiteral("into")) -> QJsonObject {
        assistant.clear();
        prompts.clear();
        stepResults.clear();
        error.clear();
        finished = false;
        const QJsonObject call{{"function", QJsonObject{{"name", "step"}, {"arguments", QJsonObject{{"kind", kind}}}}}};
        breakpointReplies = {line(QJsonObject{{"role", "assistant"}, {"tool_calls", QJsonArray{call}}}) + done,
                             say("Arrêt observé.") + done, say("Arrêt observé.") + done};
        if (kind == "over") breakpointReplies.prepend(say("Le point a enregistré zéro passage.") + done);
        assistant.ask(request);
        if (!awaitPrompt()) return {};
        assistant.answerAction(true);
        if (!wait() || !error.isEmpty() || prompts.size() != 1 || stepResults.size() != 1) return {};
        const auto review = QJsonDocument::fromJson(requests.last()).object()["messages"].toArray().last().toObject();
        if (review["role"] != "user" || !review["content"].toString().endsWith(request)) return {};
        const auto pos = stepResults.first().indexOf(marker);
        if (pos < 0) return {};
        return QJsonDocument::fromJson(stepResults.first().mid(pos + marker.size()).toUtf8()).object();
    };
    auto checkSignal = [&](const cm::StopEvent& origin, int signal) {
        const auto fields = confirmedStep("Fais un pas entrant et donne le motif d’arrêt.");
        const auto stop = debugger->lastStop();
        if (!stop || !ws->stopped() || stop->reason != cm::StopReason::Signal || int(stop->signal) != signal ||
            stop->sequence != origin.sequence + 1 || stop->threadId != origin.threadId || stop->address != origin.address ||
            !stop->hasFaultAddress) return false;
        const bool memory = signal == SIGSEGV;
        const QString address = "0x" + QString::number(origin.address, 16).toUpper();
        const auto starting = fields["from_instruction"].toObject();
        if (cm::disassemblerAvailable() && (!starting["instruction"].toString().startsWith(memory ? "mov " : "idiv ") ||
            starting["bytes"].toString().isEmpty() || fields["stop_instruction"].toObject() != starting)) return false;
        const bool ok = fields["stop_reason"] == "signal" && fields["signal_code"].toInt() == signal &&
            fields["signal_description"].toString().contains(memory ? "SIGSEGV" : "SIGFPE") &&
            fields["from_pc"] == address && fields["stop_pc"] == address && !fields.contains("changed_registers") &&
            !fields.contains("changed_flags") && !fields.contains("flags_after") &&
            !fields.contains("deadline_elapsed") && !fields.contains("breakpoint_id") &&
            !fields.contains(memory ? "signal_address" : "fault_memory_address") &&
            fields[memory ? "fault_memory_address" : "signal_address"] == (memory ? QStringLiteral("0x0") : address) &&
            stop->faultAddress == (memory ? 0 : origin.address);
        if (!ok) qCritical() << signal << fields;
        return ok;
    };
    if (!checkFixture("null_read", [&](const auto& origin) { return checkSignal(origin, SIGSEGV); }) ||
        !checkFixture("zero_divide", [&](const auto& origin) { return checkSignal(origin, SIGFPE); })) return false;
    auto checkFlags = [&](const cm::StopEvent& origin) {
        const auto comparison = ws->resolve("compare_equal");
        if (!comparison) return false;
        debugger->runTo(*comparison);
        timer.restart();
        while (!debugger->matchesStop(origin.sequence + 1, origin.threadId, *comparison) && timer.elapsed() < 5000)
            QApplication::processEvents(QEventLoop::AllEvents, 25);
        if (!debugger->matchesStop(origin.sequence + 1, origin.threadId, *comparison)) return false;
        const auto beforeCmp = debugger->registersAtStop(origin.sequence + 1, origin.threadId);
        const auto fields = confirmedStep("Fais un pas entrant et compare les drapeaux avant et après.");
        const auto afterCmp = debugger->registersAtStop(origin.sequence + 2, origin.threadId);
        if (!beforeCmp || !afterCmp || fields["stop_reason"] != "step") return false;
        const QJsonObject set{{"before", 0}, {"after", 1}}, cleared{{"before", 1}, {"after", 0}};
        const QJsonObject expected{{"ZF", set}, {"CF", cleared}, {"SF", cleared}, {"AF", cleared}};
        const auto bits = fields["flags_after"].toObject();
        if (fields["changed_flags"].toObject() != expected || bits.size() != 9 || bits["ZF"] != 1 || bits["CF"] != 0 ||
            bits["PF"] != 1 || bits["OF"] != 0 || (beforeCmp->rflags & 0xD5) != 0x95 || (afterCmp->rflags & 0xD5) != 0x44) return false;
        const auto nop = confirmedStep("Fais un seul pas et indique les drapeaux qui ont changé.");
        if (!debugger->matchesStop(origin.sequence + 3, origin.threadId, afterCmp->rip + 1) || nop["stop_reason"] != "step" ||
            !nop["changed_flags"].isObject() || !nop["changed_flags"].toObject().isEmpty() || nop["flags_after"].toObject() != bits) return false;
        if (cm::disassemblerAvailable()) {
            const QJsonObject cmpInsn{{"instruction", "cmp eax, eax"}, {"bytes", "39 c0"}};
            const QJsonObject nopInsn{{"instruction", "nop"}, {"bytes", "90"}};
            if (fields["from_instruction"].toObject() != cmpInsn || fields["stop_instruction"].toObject() != nopInsn ||
                nop["from_instruction"].toObject() != nopInsn || nop["stop_instruction"].toObject()["bytes"] != "b8 01 00 00 00") return false;
        } else if (fields.contains("from_instruction") || fields.contains("stop_instruction")) return false;
        prompts.clear();
        breakpointReplies = {line(QJsonObject{{"role", "assistant"}, {"tool_calls", QJsonArray{step}}}) + done};
        assistant.ask("Fais un pas entrant.");
        return awaitPrompt() && assistant.pendingConfirmation(); // la cible va se terminer pendant cette confirmation
    };
    if (!checkFixture("prepare_flags", checkFlags)) return false;
    auto checkCalls = [&](const cm::StopEvent& origin) {
        const auto wrapper = ws->resolve("call_wrapper"), leaf = ws->resolve("call_leaf");
        if (!wrapper || !leaf) return false;
        const auto caller = origin.address;
        auto checkStep = [&](const QString& request, const QString& kind, const QString& fromName, uint64_t from,
                             const QString& toName, uint64_t to, int breakpoint = 0) {
            const auto prior = debugger->lastStop();
            if (!prior || prior->address != from) return false;
            const auto fields = confirmedStep(request, kind);
            auto matches = [&](const char* key, const QString& name, uint64_t pc) {
                const auto symbol = fields[key].toObject();
                const auto start = ws->resolve(name);
                return start && symbol["name"] == name && symbol["start"].toString().toULongLong(nullptr, 16) == *start &&
                    symbol["offset"] == "0x" + QString::number(pc - *start, 16).toUpper();
            };
            const auto stopped = debugger->lastStop();
            return stopped && stopped->sequence == prior->sequence + 1 && stopped->threadId == origin.threadId && stopped->address == to &&
                fields["kind"] == kind && fields["stop_reason"] == (breakpoint ? "breakpoint" : "step") &&
                fields["from_pc"].toString().toULongLong(nullptr, 16) == from && fields["stop_pc"].toString().toULongLong(nullptr, 16) == to &&
                matches("from_symbol", fromName, from) && matches("stop_symbol", toName, to) &&
                fields["reached_step_target"].toBool() == (kind == "over" && to == from + 5) &&
                (breakpoint ? fields["breakpoint_id"] == breakpoint && fields["breakpoint_hit_count"] == 1
                            : !fields.contains("breakpoint_id") && !fields.contains("breakpoint_hit_count"));
        };
        const int returnPoint = debugger->addBreakpoint(caller + 5, cm::WatchKind::Execute, 1, false, nullptr);
        if (!returnPoint || !checkStep("Franchis l’appel actuel.", "over", "call_sequence", caller, "call_sequence", caller + 5, returnPoint)) {
            std::fprintf(stderr, "Le pas au-dessus a masqué le point d’arrêt posé au retour de l’appel.\n");
            return false;
        }
        const auto points = debugger->breakpoints();
        const auto hit = std::find_if(points.begin(), points.end(), [&](const auto& bp) { return bp.id == returnPoint; });
        const auto report = QJsonDocument::fromJson(assistant.callTool("list_breakpoints", {{"id", returnPoint}}).toUtf8()).object();
        if (hit == points.end() || hit->hits != 1 || report["stop_reason"] != "breakpoint" ||
            report["stop_breakpoint_id"] != returnPoint || report["breakpoints"].toArray().at(0).toObject()["hit_count"] != 1 ||
            !debugger->removeBreakpoint(returnPoint)) return false;
        const auto afterCall = debugger->registers(origin.threadId);
        if (!afterCall || afterCall->rax != 7) return false;
        if (!checkStep("Entre dans le deuxième appel.", "into", "call_sequence", caller + 5, "call_wrapper", *wrapper) ||
            !checkStep("Sors de cette fonction.", "out", "call_wrapper", *wrapper, "call_sequence", caller + 10)) return false;
        const int id = debugger->addBreakpoint(*leaf, cm::WatchKind::Execute, 1, false, nullptr);
        if (!id || !checkStep("Franchis cet appel.", "over", "call_sequence", caller + 10, "call_leaf", *leaf, id)) return false;
        const auto finalStep = confirmedStep("Exécute une instruction.");
        return finalStep["from_symbol"].toObject()["name"] == "call_leaf" && !finalStep.contains("stop_symbol") &&
            finalStep["stop_reason"] == "step" && finalStep["stop_pc"].toString().toULongLong(nullptr, 16) == *leaf + 5;
    };
    if (!checkFixture("call_sequence", checkCalls)) return false;
    breakpointReplies = {line(QJsonObject{{"role", "assistant"}, {"tool_calls", QJsonArray{step}}}) + done};
    return valid && restored && testExecReplacement(*ws, game);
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

// Compare l'édition manuelle et sa restauration au même arrêt, avant toute reprise.
static bool testEditedStop(Workspace& ws, const Assistant& assistant, const QLabel& report, uint64_t address)
{
    const auto original = cm::disassembleOne(ws.process(), address);
    if (!original || original->mnemonic == "db") return false;
    const auto& bytes = original->bytes;
    const auto saved = QByteArray(reinterpret_cast<const char*>(bytes.data()), bytes.size()).toHex(' ');
    const QString before = QString::fromStdString(original->text()) + "  [" + QString::fromLatin1(saved) + "]";
    auto& patches = *ws.patches();
    const std::vector<uint8_t> sample = bytes.size() > 1 ? std::vector<uint8_t>(bytes.size(), 0x90) : std::vector<uint8_t>{0x66, 0x90};
    std::vector<uint8_t> initial(sample.size());
    if (!ws.process().readExact(address, initial.data(), initial.size())) return false;
    QString error;
    if (!report.text().contains(before) || !writeCodePatch(ws.process(), patches, address, sample, &error)) return false;
    ws.notifyPatchesChanged();
    const auto baselineLabel = Assistant::tr("Octets d’origine décodés à 0x%1 : %2")
        .arg(QString::number(address, 16).toUpper(), before);
    const auto state = assistant.callTool("debug_state", {});
    const QString observed = bytes.size() > 1 ? "[90]" : "[66 90]";
    const bool fullReport = report.text().contains(baselineLabel) && report.text().contains(observed) &&
                            state.contains(baselineLabel) && state.contains(observed);
    // Une restauration impossible doit conserver le journal pour le prochain essai.
    cm::Process closed;
    const auto pending = patches;
    const bool kept = !restoreCodePatch(closed, patches, address, &error) && !error.isEmpty() && patches == pending;
    if (!restoreCodePatch(ws.process(), patches, address)) return false;
    ws.notifyPatchesChanged();
    if (!fullReport || !kept || !report.text().contains(before) || report.text().contains(baselineLabel)) return false;
    if (bytes.size() > 1) {
        // Un seul octet sauvegardé ne suffit pas pour redécoder l'ancienne instruction.
        if (!writeCodePatch(ws.process(), patches, address, {0x90}, &error)) return false;
        ws.notifyPatchesChanged();
        const auto difference = Assistant::tr("Modification à 0x%1 : %2 → %3").arg(
            QString::number(address, 16).toUpper(), QString::fromLatin1(saved.left(2)), QStringLiteral("90"));
        const auto partialState = assistant.callTool("debug_state", {});
        const bool partial = report.text().contains(difference) && !report.text().contains(baselineLabel) &&
                             partialState.contains(difference) && !partialState.contains(baselineLabel);
        // Deux éditions adjacentes couvrent maintenant toute l'instruction d'origine.
        if (!writeCodePatch(ws.process(), patches, address + 1, std::vector<uint8_t>(bytes.size() - 1, 0x90), &error)) return false;
        ws.notifyPatchesChanged();
        const bool joined = report.text().contains(baselineLabel);
        if (!restoreCodePatch(ws.process(), patches, address + 1) || !restoreCodePatch(ws.process(), patches, address)) return false;
        ws.notifyPatchesChanged();
        if (!partial || !joined || !report.text().contains(before) || report.text().contains(difference)) return false;
    }
    std::vector<uint8_t> restored(initial.size());
    return ws.stopped() && ws.process().readExact(address, restored.data(), restored.size()) && restored == initial;
}

// Liste des fonctions (modèle) : une ligne par fonction de l'analyse, filtre, tri par nom, adresse à l'activation.
// Analyse › Noms appris… : le module analysé est retenu, listé, puis oublié.
static bool testLearnedNames(Workspace& ws, uint64_t address)
{
    QTemporaryDir folder;
    const QByteArray before = qgetenv("DOLLYDBG_LEARNED_DIR");
    qputenv("DOLLYDBG_LEARNED_DIR", folder.path().toUtf8());
    const bool ok = [&] {
        LearnedDialog dialog(ws, address);
        auto* name = dialog.findChild<QLineEdit*>("learnedName");
        auto* learn = dialog.findChild<QPushButton*>("learnNames");
        auto* forget = dialog.findChild<QPushButton*>("forgetNames");
        auto* list = dialog.findChild<QTreeWidget*>("learnedBases");
        if (!name || !learn || !forget || !list || !learn->isEnabled() || forget->isEnabled() || name->text().isEmpty()) return false;
        name->setText("Essai / 1");
        learn->click();
        if (list->topLevelItemCount() != 1 || list->topLevelItem(0)->text(0) != "Essai / 1" || list->topLevelItem(0)->text(1).toInt() < 3) return false;
        dialog.show();
        QApplication::processEvents();
        if (const QString grab = qEnvironmentVariable("DOLLYDBG_GRAB"); !grab.isEmpty()) dialog.grab().save(grab + "/noms-appris.png");
        list->setCurrentItem(list->topLevelItem(0));
        QTimer::singleShot(0, &dialog, [] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) box->button(QMessageBox::Yes)->click();
        });
        forget->click();
        return list->topLevelItemCount() == 0 && learnedfunctions::all().isEmpty();
    }();
    if (before.isEmpty()) qunsetenv("DOLLYDBG_LEARNED_DIR");
    else qputenv("DOLLYDBG_LEARNED_DIR", before);
    if (!ok) std::fprintf(stderr, "\nLearned names: dialog\n");
    return ok;
}

static bool testFunctionsList(Workspace& ws, uint64_t address)
{
    QElapsedTimer wait;
    wait.start();
    ws.analyze(address);
    while (!ws.analysis(address) && wait.elapsed() < 10000) QApplication::processEvents(QEventLoop::AllEvents, 25);
    const auto analysis = ws.analysis(address);
    if (!analysis || analysis->functions.empty()) {
        std::fprintf(stderr, "\n%s\n", "Functions list: no analysis of the module");
        return false;
    }
    FunctionsTool tool(ws);
    auto* view = tool.findChild<QTreeView*>();
    auto* filter = tool.findChild<QLineEdit*>();
    if (!view || !filter) {
        std::fprintf(stderr, "\n%s\n", "Functions list: view or filter missing");
        return false;
    }
    // Outil ouvert après l'analyse : rempli dès sa création, sur le module de l'analyse.
    if (auto* combo = tool.findChild<QComboBox*>())
        combo->setCurrentIndex(combo->findData(QVariant::fromValue<qulonglong>(analysis->module.base)));
    auto* m = view->model();
    if (m->rowCount() != static_cast<int>(analysis->functions.size())) {
        std::fprintf(stderr, "\nFunctions list: %d rows for %zu functions\n", m->rowCount(), analysis->functions.size());
        return false;
    }
    filter->setText(QStringLiteral("main"));
    bool found = false;
    for (int r = 0; r < m->rowCount(); ++r)
        found = found || (m->index(r, 1).data().toString() == QLatin1String("main") &&
                          m->index(r, 0).data(Qt::UserRole).toULongLong() == address);
    if (!found || m->rowCount() >= static_cast<int>(analysis->functions.size())) {
        std::fprintf(stderr, "\nFunctions list: filter on main, %d rows\n", m->rowCount());
        return false;
    }
    filter->clear();
    view->sortByColumn(1, Qt::DescendingOrder);
    for (int r = 1; r < m->rowCount(); ++r)
        if (m->index(r - 1, 1).data().toString().compare(m->index(r, 1).data().toString(), Qt::CaseInsensitive) < 0) {
            std::fprintf(stderr, "\nFunctions list: not sorted by name\n");
            return false;
        }
    if (m->index(0, 0).data().toString().isEmpty()) { // adresse décrite à la demande
        std::fprintf(stderr, "\n%s\n", "Functions list: empty address text");
        return false;
    }
    // Fonctions de bibliothèque : bouton visible seulement s'il y en a, qui les masque ; provenance en infobulle.
    auto* library = tool.findChild<QToolButton*>(QStringLiteral("libraryFunctions"));
    if (!library || !library->isHidden()) {
        std::fprintf(stderr, "\n%s\n", "Functions list: library button shown without library functions");
        return false;
    }
    struct Open : FunctionsTool {
        using FunctionsTool::fill;
    };
    cm::ModuleAnalysis marked = *analysis;
    const int total = static_cast<int>(marked.functions.size());
    marked.functions[0].library = "Visual C++ 2010";
    marked.functions[1].library = "egui 0.31.1";
    marked.functions[1].source = "egui/context.rs:12-40";
    view->sortByColumn(0, Qt::AscendingOrder);
    (tool.*&Open::fill)(marked);
    const QString tip = m->index(1, 1).data(Qt::ToolTipRole).toString();
    const bool shown = !library->isHidden() && library->isChecked() && m->rowCount() == total;
    library->setChecked(false);
    const bool hidden = m->rowCount() == total - 2;
    library->setChecked(true);
    QSettings().remove(QStringLiteral("functions/library"));
    if (!shown || !hidden || m->rowCount() != total || !tip.contains(QLatin1String("egui 0.31.1")) || !tip.contains(QLatin1String("egui/context.rs:12-40"))) {
        std::fprintf(stderr, "\nFunctions list: library functions, shown %d, hidden %d, tip %s\n", shown, hidden, qPrintable(tip));
        return false;
    }
    return true;
}

// ---- Lot C (interface)

// Encodeur PNG du stub (--screenshot x.png) : relu par Qt, pixels identiques, plusieurs blocs « stored ».
static bool testPngEncoder()
{
    for (const QSize size : {QSize(3, 2), QSize(181, 157)}) {
        std::vector<uint32_t> px(static_cast<size_t>(size.width()) * size.height());
        for (size_t i = 0; i < px.size(); ++i) px[i] = static_cast<uint32_t>((i * 2654435761u) & 0xFFFFFF);
        const auto data = cm::png::encodeRgb(px.data(), size.width(), size.height());
        QImage img;
        if (!img.loadFromData(QByteArray(reinterpret_cast<const char*>(data.data()), static_cast<qsizetype>(data.size())), "PNG") ||
            img.size() != size) {
            qCritical("PNG encoder: image unreadable (%dx%d)", size.width(), size.height());
            return false;
        }
        for (int y = 0; y < size.height(); ++y)
            for (int x = 0; x < size.width(); ++x)
                if ((img.pixel(x, y) & 0xFFFFFF) != px[static_cast<size_t>(y) * size.width() + x]) {
                    qCritical("PNG encoder: pixel %d,%d differs", x, y);
                    return false;
                }
    }
    return true;
}

// Générateurs de patcher / trainer : le dossier personnel s'affiche « ~ », le chemin lu reste complet.
static bool testStubPaths()
{
    const QString home = QDir::homePath();
    if (StubForm::shortPath(home + "/jeux/prog") != QLatin1String("~/jeux/prog") ||
        StubForm::fullPath(QStringLiteral("~/jeux/prog")) != home + "/jeux/prog" ||
        StubForm::shortPath(QStringLiteral("/opt/jeu")) != QLatin1String("/opt/jeu")) {
        qCritical("Stub paths: home not abbreviated");
        return false;
    }
    auto* target = new QLineEdit;
    StubForm form(QStringLiteral("Patcher"), QStringLiteral("Patch prog"), QStringLiteral("Fichier :"), target,
                  QStringLiteral("patcher"), home + "/jeux");
    bool shown = false;
    for (auto* e : form.findChildren<QLineEdit*>())
        shown = shown || e->text().startsWith(QLatin1String("~/jeux/"));
    for (auto* e : form.findChildren<QLineEdit*>())
        if (e->text().contains(home)) shown = false;
    if (!shown || !form.output().startsWith(home + "/jeux/")) {
        qCritical() << "Stub paths: output field" << form.output();
        return false;
    }
    return true;
}

// Ctrl+S : un seul raccourci actif ; le fichier hexa quand l'éditeur hexa a le focus, la table ailleurs.
static bool testSaveShortcut(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    QTemporaryDir dir;
    if (!ws || !dir.isValid()) return false;
    const QString path = dir.filePath("save.bin");
    {
        QFile f(path);
        if (!f.open(QIODevice::WriteOnly) || f.write(QByteArray(16, '\0')) != 16) return false;
    }
    HexHub* hub = HexHub::of(*ws);
    QString err;
    HexDocument* doc = hub->openFile(path, &err);
    if (!doc) {
        qCritical() << "Ctrl+S: cannot open" << err;
        return false;
    }
    hub->showDocument(doc);
    QApplication::processEvents();
    auto saveActions = [&] {
        QList<QAction*> found;
        for (QAction* a : window.findChildren<QAction*>())
            if (a->isEnabled() && a->shortcut() == QKeySequence(QKeySequence::Save)) found << a;
        return found;
    };
    bool ok = doc->overwrite(0, {0xAB}, &err);
    HexEditor* editor = hub->editorFor(doc);
    if (ok && editor) {
        editor->setFocus();
        QApplication::processEvents();
        const auto inHex = saveActions();
        if (inHex.size() != 1 || inHex.first()->objectName() != QLatin1String("saveHexFile")) {
            qCritical("Ctrl+S in the hex editor: %lld action(s)", static_cast<long long>(inHex.size()));
            ok = false;
        } else {
            inHex.first()->trigger();
            QFile f(path);
            ok = f.open(QIODevice::ReadOnly) && static_cast<uint8_t>(f.read(1).at(0)) == 0xAB && !doc->dirty();
            if (!ok) qCritical("Ctrl+S in the hex editor: file not saved");
        }
    } else {
        qCritical() << "Ctrl+S: no hex editor for the file" << err;
        ok = false;
    }
    // Focus hors de l'éditeur hexa : la table de triche reprend Ctrl+S.
    QWidget* other = nullptr;
    for (const char* id : {"log", "console", "cpu"})
        if (QWidget* t = window.toolWidget(QString::fromLatin1(id)))
            for (auto* w : t->findChildren<QWidget*>())
                if (!other && w->isVisible() && (w->focusPolicy() & Qt::StrongFocus) == Qt::StrongFocus) other = w;
    if (ok && other) {
        other->setFocus();
        QApplication::processEvents();
        const auto outside = saveActions();
        if (outside.size() != 1 || outside.first()->objectName() != QLatin1String("saveTable")) {
            qCritical("Ctrl+S outside the hex editor: %lld action(s)", static_cast<long long>(outside.size()));
            ok = false;
        }
    }
    hub->closeDocument(doc, &window);
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete); // onglet fermé détruit avant les tests suivants
    return ok;
}

// Étiquette posée pendant un arrêt : le CPU reste sur l'adresse étiquetée (il ne revient pas sur rip).
static bool testLabelKeepsView(Workspace& ws, uint64_t ip)
{
    const auto analysis = ws.analysis(ip);
    uint64_t target = 0;
    if (analysis)
        for (auto& f : analysis->functions)
            if (!target && (f.start > ip + 0x400 || f.start + 0x400 < ip)) target = f.start + 1;
    if (!target) return false;
    CpuTool tool(ws);
    tool.resize(900, 600);
    tool.show();
    QApplication::processEvents();
    tool.view()->setAddress(target);
    QApplication::processEvents();
    ws.setLabel(target, QStringLiteral("lot_c_label"));
    for (int i = 0; i < 3; ++i) QApplication::processEvents();
    const bool ok = tool.view()->selection() == target;
    ws.setLabel(target, QString());
    if (!ok) qCritical("Label: the CPU view left the labelled address");
    return ok;
}

// X dans les panneaux Chaînes et Fonctions : références de la ligne choisie, dans Résultats.
static bool testReferenceKey(Workspace& ws, uint64_t address)
{
    const auto analysis = ws.analysis(address);
    if (!analysis) return false;
    int results = 0;
    QObject guard;
    QObject::connect(&ws, &Workspace::resultsReady, &guard, [&] { ++results; });
    auto check = [&](QWidget& tool, int refColumn) {
        if (auto* combo = tool.findChild<QComboBox*>())
            combo->setCurrentIndex(combo->findData(QVariant::fromValue<qulonglong>(analysis->module.base)));
        auto* view = tool.findChild<QTreeView*>();
        if (!view) return false;
        int row = -1;
        for (int r = 0; r < view->model()->rowCount() && row < 0; ++r)
            if (view->model()->index(r, refColumn).data().toInt() > 0) row = r;
        if (row < 0) return false;
        view->setCurrentIndex(view->model()->index(row, 0));
        QAction* x = nullptr;
        for (QAction* a : view->actions())
            if (a->shortcut() == QKeySequence(Qt::Key_X)) x = a;
        if (!x) return false;
        const int before = results;
        x->trigger();
        return results == before + 1;
    };
    StringsTool strings(ws);
    FunctionsTool functions(ws);
    if (!check(strings, 1) || !check(functions, 3)) {
        qCritical("X in the Strings or Functions panel: no references shown");
        return false;
    }
    return true;
}

// hexTemplate / « Ouvrir avec un modèle » : adresse du processus → modèle appliqué à la mémoire, même quand
// un fichier ouvert dans l'éditeur hexa est le document actif.
static bool testTemplateOnMemory(Workspace& ws, uint64_t address)
{
    HexHub* hub = HexHub::of(ws);
    HexDocument* file = hub->newDocument(QStringLiteral("lot-c-file"), QByteArray(16, '\0'));
    hub->showDocument(file);
    if (HexEditor* e = hub->editorFor(file)) hub->setActive(e);
    if (!hub->active() || hub->active()->document() != file) {
        qCritical("Template: file editor not active");
        return false;
    }
    hub->memory()->setTemplate(nullptr);
    emit ws.templateRequested(address, QStringLiteral("u8 a[4] @ 0;"));
    QElapsedTimer wait;
    wait.start();
    while (!hub->memory()->templateResult() && wait.elapsed() < 3000) QApplication::processEvents(QEventLoop::AllEvents, 20);
    const auto r = hub->memory()->templateResult();
    const bool ok = r && r->error.empty() && !r->roots.empty() && !file->templateResult();
    if (!ok) qCritical() << "Template: not applied to the memory" << (r ? QString::fromStdString(r->error) : QString("(none)"));
    hub->memory()->setTemplate(nullptr);
    hub->closeDocument(file, nullptr);
    return ok;
}

// Notes : la corbeille de la colonne 0 retire la note de sa ligne ; « Tout retirer » vide la liste.
static bool testNotesBin(Workspace& ws, uint64_t address)
{
    std::unique_ptr<QWidget> tool(createNotesTool(ws));
    auto* t = qobject_cast<QTableWidget*>(tool.get());
    if (!t) return false;
    const QString expr = ws.addressExpression(address), expr2 = ws.addressExpression(address + 1);
    ws.table()->setComment(expr, QStringLiteral("note à retirer"));
    ws.table()->setComment(expr2, QStringLiteral("seconde note"));
    ws.setLabel(address + 2, QStringLiteral("etiquette_test"));
    auto rowOf = [&](const QString& text) {
        for (int r = 0; r < t->rowCount(); ++r)
            if (t->item(r, 3) && t->item(r, 3)->text() == text) return r;
        return -1;
    };
    const int row = rowOf(QStringLiteral("note à retirer"));
    if (row < 0 || t->item(row, 0)->icon().isNull()) {
        qCritical("Notes: comment row or bin icon missing");
        return false;
    }
    emit t->cellClicked(row, 0);
    for (int i = 0; i < 3; ++i) QApplication::processEvents();
    const bool gone = rowOf(QStringLiteral("note à retirer")) < 0 && rowOf(QStringLiteral("seconde note")) >= 0;
    if (!gone) {
        qCritical("Notes: the bin did not remove only its own row");
        return false;
    }
    // Étiquette retirée par son expression ; puis la liste se vide.
    for (int r = t->rowCount() - 1; r >= 0; --r) emit t->cellClicked(r, 0);
    for (int i = 0; i < 3; ++i) QApplication::processEvents();
    if (t->rowCount() != 0 || !ws.labels().isEmpty() || !ws.table()->comments().empty()) {
        qCritical("Notes: rows left after removing every one");
        return false;
    }
    return true;
}

// Liste des patchs : décocher remet le code d'origine sans retirer la ligne, recocher réécrit le patch,
// « Oublier » sur un patch appliqué le restaure puis le retire.
static bool testPatchList(Workspace& ws, uint64_t address)
{
    std::unique_ptr<QWidget> tool(createPatchesTool(ws));
    auto* t = tool->findChild<QTableWidget*>();
    const auto ins = cm::disassembleOne(ws.process(), address);
    if (!t || !ins) return false;
    const std::vector<uint8_t> original = ins->bytes, nops(original.size(), 0x90);
    const auto savedBefore = ws.savedPatches().size();
    QString error;
    if (nops == original || !writeCodePatch(ws.process(), *ws.patches(), address, nops, &error)) return false;
    ws.notifyPatchesChanged();
    auto bytes = [&] {
        std::vector<uint8_t> b(original.size());
        return ws.process().readExact(address, b.data(), b.size()) ? b : std::vector<uint8_t>{};
    };
    auto row = [&]() -> QTableWidgetItem* {
        for (int r = 0; r < t->rowCount(); ++r)
            if (t->item(r, 1)->data(Qt::UserRole).toULongLong() == address) return t->item(r, 1);
        return nullptr;
    };
    auto settle = [] {
        for (int i = 0; i < 3; ++i) QApplication::processEvents();
    };
    auto* it = row();
    if (!it || it->checkState() != Qt::Checked || bytes() != nops) return false;
    it->setCheckState(Qt::Unchecked);
    settle();
    it = row();
    if (!it || it->checkState() != Qt::Unchecked || ws.patches()->count(address) || bytes() != original ||
        ws.savedPatches().size() != savedBefore + 1) {
        qCritical("Unchecked patch: not restored or not kept in the list");
        return false;
    }
    it->setCheckState(Qt::Checked);
    settle();
    it = row();
    if (!it || it->checkState() != Qt::Checked || !ws.patches()->count(address) || bytes() != nops ||
        ws.savedPatches().size() != savedBefore) {
        qCritical("Checked patch: not applied again");
        return false;
    }
    // Export de la liste : JSON et CSV.
    QTemporaryDir dir;
    QString error2;
    if (!dir.isValid() || !ws.exportPatches(dir.filePath("p.json"), &error2) || !ws.exportPatches(dir.filePath("p.csv"), &error2)) return false;
    QFile json(dir.filePath("p.json")), csv(dir.filePath("p.csv"));
    if (!json.open(QIODevice::ReadOnly) || !csv.open(QIODevice::ReadOnly)) return false;
    const auto exported = QJsonDocument::fromJson(json.readAll()).object();
    const auto nopsHex = QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(nops.data()), nops.size()).toHex(' ').toUpper());
    const bool listed = std::any_of(exported["patches"].toArray().cbegin(), exported["patches"].toArray().cend(), [&](const QJsonValue& v) {
        const auto o = v.toObject();
        return o["state"] == "applied" && o["patched"] == nopsHex && o["absolute"].toString().toULongLong(nullptr, 16) == address;
    });
    const auto csvText = QString::fromUtf8(csv.readAll());
    if (exported["format"] != "dollydbg-patches" || !listed || !csvText.startsWith("address,absolute,state,original,patched\n") ||
        !csvText.contains(",applied,") || !csvText.contains(nopsHex)) {
        qCritical("Patch export incomplete");
        return false;
    }
    const int bp = ws.debugger()->addBreakpoint(address, cm::WatchKind::Execute, 1, false, nullptr);
    if (!bp || !ws.exportBreakpoints(dir.filePath("b.json"), &error2) || !ws.exportBreakpoints(dir.filePath("b.csv"), &error2)) return false;
    ws.debugger()->removeBreakpoint(bp);
    // Import : JSON puis CSV (le point d'arrêt est reposé) ; un patch déjà appliqué n'est pas ajouté deux fois.
    for (const char* name : {"b.json", "b.csv"}) {
        const int n = ws.importBreakpoints(dir.filePath(name), &error2);
        const int got = ws.debugger()->breakpointAt(address);
        if (n != 1 || !got) {
            qCritical("Breakpoint import failed (%s): %d %s", name, n, qPrintable(error2));
            return false;
        }
        ws.debugger()->removeBreakpoint(got);
    }
    if (ws.importPatches(dir.filePath("p.json"), &error2) != 0 || ws.importPatches(dir.filePath("p.csv"), &error2) != 0 ||
        ws.importBreakpoints(dir.filePath("p.json"), &error2) != -1) {
        qCritical("Import: duplicate patch added or wrong file accepted");
        return false;
    }
    QFile bjson(dir.filePath("b.json"));
    if (!bjson.open(QIODevice::ReadOnly)) return false;
    const auto bps = QJsonDocument::fromJson(bjson.readAll()).object()["breakpoints"].toArray();
    if (!std::any_of(bps.cbegin(), bps.cend(), [&](const QJsonValue& v) {
            const auto o = v.toObject();
            return o["kind"] == "execute" && o["absolute"].toString().toULongLong(nullptr, 16) == address;
        })) {
        qCritical("Breakpoint export incomplete");
        return false;
    }
    // Patch désactivé dont les octets sont pourtant en mémoire (binaire patché sur le disque) : reconnu comme
    // appliqué au chargement, et la case se coche sans erreur.
    it->setCheckState(Qt::Unchecked);
    settle();
    if (!ws.process().write(address, nops) || ws.adoptPresentPatches() != 1 || !ws.patches()->count(address)) {
        qCritical("Patch already in memory not adopted");
        return false;
    }
    settle();
    it = row();
    if (!it || it->checkState() != Qt::Checked) return false;
    it->setCheckState(Qt::Unchecked);
    settle();
    it = row();
    if (!it || !ws.process().write(address, nops)) return false;
    it->setCheckState(Qt::Checked);
    settle();
    it = row();
    if (!it || it->checkState() != Qt::Checked || !ws.patches()->count(address) || bytes() != nops) {
        qCritical("Checking a patch already in memory failed");
        return false;
    }
    // Corbeille de la ligne (colonne 0) : oublie le patch.
    emit t->cellClicked(it->row(), 0);
    settle();
    if (row() || ws.patches()->count(address) || bytes() != original || ws.savedPatches().size() != savedBefore) {
        qCritical("Forgotten patch: still listed or not restored");
        return false;
    }
    // Passé à la table de triche : un script qui applique le patch et remet l'origine, pour un trainer. Appliqué, il
    // quitte la liste et son script le reprend (mémoire inchangée) ; désactivé, son script attend, inactif.
    auto* table = ws.table();
    auto toggle = [&](int r, bool on) {
        QString why;
        return table->setActive(r, on, &why) && bytes() == (on ? nops : original);
    };
    if (!writeCodePatch(ws.process(), *ws.patches(), address, nops, &error)) return false;
    ws.notifyPatchesChanged();
    settle();
    const int rowsBefore = table->rowCount();
    if (!ws.patchToTable({}, address, &error) || ws.patches()->count(address) || row() || table->rowCount() != rowsBefore + 1 ||
        table->entry(rowsBefore).kind != CheatEntry::Script || !table->entry(rowsBefore).active || bytes() != nops ||
        !table->entry(rowsBefore).script.contains("[DISABLE]")) {
        qCritical("Applied patch to cheat table: %s", qPrintable(error));
        return false;
    }
    if (!toggle(rowsBefore, false) || !toggle(rowsBefore, true) || !toggle(rowsBefore, false)) {
        qCritical("Script of an applied patch does not toggle");
        return false;
    }
    if (!writeCodePatch(ws.process(), *ws.patches(), address, nops, &error)) return false;
    ws.notifyPatchesChanged();
    settle();
    if (!ws.restorePatch(address, &error) || ws.savedPatches().size() != savedBefore + 1) return false;
    const QString expr = ws.savedPatches().back().address;
    if (!ws.patchToTable(expr, 0, &error) || ws.savedPatches().size() != savedBefore || row() || table->rowCount() != rowsBefore + 2 ||
        table->entry(rowsBefore + 1).active || bytes() != original || !toggle(rowsBefore + 1, true) || !toggle(rowsBefore + 1, false)) {
        qCritical("Disabled patch to cheat table: %s", qPrintable(error));
        return false;
    }
    table->removeEntries({rowsBefore, rowsBefore + 1});
    return true;
}

// Le relevé et son lien CPU doivent fonctionner même sans modèle.
static bool testStopLink(Workspace& ws)
{
    AssistantTool panel(ws);
    auto* button = panel.findChild<QToolButton*>("ExplainStop");
    auto* chat = panel.findChild<QTextBrowser*>("AssistantConversation");
    const auto stop = ws.debugger()->lastStop();
    if (!stop || !button || !button->isEnabled() || !chat) return false;
    const QString savedModel = Assistant::model();
    Assistant::setModel({});
    button->click();
    Assistant::setModel(savedModel);
    const auto ip = chat->document()->find(QStringLiteral("0x%1").arg(stop->address, 0, 16));
    if (ip.isNull() || !ip.charFormat().isAnchor()) return false;
    quint64 visited = 0;
    QObject::connect(&ws, &Workspace::codeRequested, &panel, [&](quint64 address) { visited = address; });
    emit chat->anchorClicked(QUrl(ip.charFormat().anchorHref()));
    if (visited != stop->address) return false;
    auto* automatic = panel.findChild<QToolButton*>("AutoStopReport");
    auto* report = panel.findChild<QLabel*>("LastStopReport");
    if (!automatic || !report || !report->isHidden()) return false;
    automatic->click();
    const auto main = ws.resolve("main");
    if (!main || !ws.addBreakpoint(*main, cm::WatchKind::Execute, 1, false)) return false;
    const int id = ws.debugger()->breakpointAt(*main);
    ws.debugger()->resume();
    QElapsedTimer wait;
    wait.start();
    const QString needle = QStringLiteral("#%1").arg(id);
    while (!report->text().contains(needle) && wait.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 25);
    const auto hit = ws.debugger()->lastStop();
    ws.debugger()->removeBreakpoint(id);
    if (!hit || hit->breakpoint != id || report->isHidden() || !report->text().contains(needle) ||
        !report->text().contains(QString::number(*main, 16), Qt::CaseInsensitive)) return false;
    if (cm::SourceLines::available() && !report->text().contains(QRegularExpression("testgame\\.cpp:[1-9][0-9]*"))) {
        qCritical() << "Missing source location in stop report" << report->text();
        return false;
    }
    auto* assistant = panel.findChild<Assistant*>();
    if (!assistant || !testEditedStop(ws, *assistant, *report, *main)) {
        qCritical() << "Incorrect manual edit or restoration evidence" << report->text();
        return false;
    }
    if (!testPatchList(ws, *main)) return false;
    if (!testNotesBin(ws, *main)) return false;
    if (!testFunctionsList(ws, *main) || !testLearnedNames(ws, *main)) return false;
    if (!testLabelKeepsView(ws, *main) || !testReferenceKey(ws, *main) || !testTemplateOnMemory(ws, *main)) return false;
    ws.debugger()->stepInto();
    wait.restart();
    while ((report->isHidden() || report->text().contains(needle)) && wait.elapsed() < 5000)
        QApplication::processEvents(QEventLoop::AllEvents, 25);
    const auto step = ws.debugger()->lastStop();
    if (!step || step->reason != cm::StopReason::Step || step->sequence <= hit->sequence ||
        step->address == *main || report->isHidden() || report->text() != assistant->stopSummary(*step)) return false;
    if (!assistant->selectElfInstruction({{"file", "module.o"}}).isEmpty() || !report->isHidden()) return false;
    assistant->clear();
    if (report->isHidden() || report->text() != assistant->stopSummary(*step)) return false;
    ws.debugger()->resume();
    wait.restart();
    while (!report->isHidden() && wait.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 25);
    if (!report->isHidden() || ws.stopped()) return false;
    ws.debugger()->pause();
    wait.restart();
    while (report->isHidden() && wait.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 25);
    const auto pause = ws.debugger()->lastStop();
    if (!pause || pause->reason != cm::StopReason::Pause || pause->sequence <= step->sequence ||
        report->isHidden() || report->text() != assistant->stopSummary(*pause)) return false;
    automatic->click();
    return report->isHidden();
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
        // Juste après launch(), le programme est arrêté sans événement avant de repartir vers son point d'entrée :
        // seul lastStop() prouve que cet arrêt-là est atteint.
        while (!(ws->stopped() && ws->debugger()->lastStop()) && t.elapsed() < 5000) QApplication::processEvents(QEventLoop::AllEvents, 20);
        if (!testStopLink(*ws)) problems << QStringLiteral("Assistant : le relevé d’arrêt ou son lien CPU manque.");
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

// Même dialogue avec un serveur compatible OpenAI (llama-server) sur un socket local : refus de l'API d'Ollama,
// flux « data: », arguments d'outil en fragments, résultat rattaché à son appel, erreur sous forme d'objet.
// Prix des modèles (OpenRouter) : affichés dans la liste, filtre « gratuits », classement par prix dans les deux sens.
static bool testModelPrices()
{
    auto fail = [](const QString& why) {
        std::fprintf(stderr, "Model prices: %s\n", qPrintable(why));
        return false;
    };
    auto* panel = assistantPanel();
    auto* assistant = panel ? panel->findChild<Assistant*>() : nullptr;
    QComboBox *models = nullptr, *order = nullptr;
    if (panel)
        for (auto* box : panel->findChildren<QComboBox*>()) {
            if (box->accessibleName() == QObject::tr("Modèle")) models = box;
            if (box->accessibleName() == QObject::tr("Classement des modèles")) order = box;
        }
    if (!assistant || !models || !order) return fail("panneau incomplet");
    // Prix par jeton, en texte ; un routeur à prix négatif ; un modèle sans prix.
    const QByteArray list = R"({"data":[
        {"id":"b/cher","pricing":{"prompt":"0.000015","completion":"0.000075"}},
        {"id":"a/moyen","pricing":{"prompt":"0.000001","completion":"0.000002"}},
        {"id":"c/libre:free","pricing":{"prompt":"0","completion":"0"}},
        {"id":"openrouter/auto","pricing":{"prompt":"-1","completion":"-1"}},
        {"id":"d/inconnu"}]})";
    QTcpServer server;
    if (!server.listen(QHostAddress::LocalHost)) return fail("écoute");
    QObject::connect(&server, &QTcpServer::newConnection, &server, [&] {
        QTcpSocket* socket = server.nextPendingConnection();
        QObject::connect(socket, &QTcpSocket::readyRead, socket, [&, socket] {
            const QByteArray head = socket->readAll();
            const bool models = head.startsWith("GET /v1/models");
            const QByteArray body = models ? list : QByteArray("{}");
            socket->write((models ? "HTTP/1.1 200 OK" : "HTTP/1.1 404 Not Found") + QByteArray("\r\nConnection: close\r\nContent-Length: ") +
                          QByteArray::number(body.size()) + "\r\n\r\n" + body);
            socket->disconnectFromHost();
        });
        QObject::connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
    });
    const QString savedUrl = Assistant::serverUrl(), savedModel = Assistant::model();
    const QVariant savedOrder = QSettings().value(QStringLiteral("assistant/modelOrder"));
    const auto restore = qScopeGuard([&] {
        Assistant::setServerUrl(savedUrl);
        Assistant::setModel(savedModel);
        QSettings().setValue(QStringLiteral("assistant/modelOrder"), savedOrder);
        // Pas de nouvelle demande de liste : sa réponse (ou son échec, sans serveur) arriverait pendant un test suivant.
    });
    Assistant::setServerUrl(QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort()));
    Assistant::setModel(QStringLiteral("a/moyen"));
    bool listed = false;
    const auto connection = QObject::connect(assistant, &Assistant::modelsListed, &server, [&] { listed = true; });
    assistant->listModels();
    QElapsedTimer t;
    t.start();
    while (!listed && t.elapsed() < 10000) QApplication::processEvents(QEventLoop::AllEvents, 20);
    QObject::disconnect(connection);
    QApplication::processEvents();
    if (!listed || order->isHidden()) return fail("liste non lue ou classement caché");
    auto shown = [&] {
        QStringList names;
        for (int i = 0; i < models->count(); ++i)
            if (!models->itemData(i).toString().isEmpty()) names << models->itemData(i).toString();
        return names.join(' ');
    };
    auto price = [&](const QString& name) { return models->itemData(models->findData(name), Qt::UserRole + 1).toString(); };
    if (price("a/moyen") != "$1 / $2" || price("b/cher") != "$15 / $75" || price("c/libre:free") != QObject::tr("gratuit") ||
        !price("openrouter/auto").isEmpty() || !price("d/inconnu").isEmpty())
        return fail("prix : " + price("a/moyen") + " | " + price("b/cher") + " | " + price("c/libre:free"));
    const QStringList expected = {QString(), "c/libre:free", "c/libre:free a/moyen b/cher d/inconnu openrouter/auto",
                                  "b/cher a/moyen c/libre:free d/inconnu openrouter/auto"};
    for (int i = 1; i < 4; ++i) {
        order->setCurrentIndex(i);
        emit order->activated(i);
        if (shown() != expected[i]) return fail(QStringLiteral("classement %1 : %2").arg(i).arg(shown()));
    }
    if (models->currentText() != "a/moyen") return fail("modèle choisi perdu : " + models->currentText());
    std::printf("Prix des modèles : affichés, gratuits filtrés, classés dans les deux sens.\n");
    return true;
}

static bool testAssistantOpenAi(MainWindow& window)
{
#if QT_VERSION < QT_VERSION_CHECK(6, 8, 0)
    return true; // pas de HTTP sur socket local
#endif
    auto* ws = window.findChild<Workspace*>();
    QTemporaryDir dir;
    if (!ws || !dir.isValid()) return false;
    const auto chunk = [](const QJsonObject& delta) {
        return "data: " + QJsonDocument(QJsonObject{{"choices", QJsonArray{QJsonObject{{"index", 0}, {"delta", delta}}}}}).toJson(QJsonDocument::Compact) + "\n\n";
    };
    const auto call = [&](int index, const QJsonObject& fn) {
        return chunk({{"tool_calls", QJsonArray{QJsonObject{{"index", index}, {"function", fn}}}}});
    };
    const QByteArray end = "data: [DONE]\n\n";
    const QList<QByteArray> script = {
        chunk({{"role", "assistant"}, {"content", QJsonValue::Null}}) + chunk({{"reasoning_content", "Hmm"}}) +
            call(0, {{"name", "disassemble"}, {"arguments", "{\"addr"}}) + call(0, {{"arguments", "ess\":\"0x10\"}"}}) +
            call(1, {{"name", "debug_state"}, {"arguments", "{}"}}) + end,
        chunk({{"content", "Premier jet."}}) + end,
        chunk({{"content", "Réponse "}}) + chunk({{"content", "finale."}}) + end,
    };
    QStringList paths, heads;
    QList<QJsonObject> chats;
    int emptyReplies = 0;
    QLocalServer server;
    const QString socketPath = dir.filePath("llm.sock");
    if (!server.listen(socketPath)) return false;
    QObject::connect(&server, &QLocalServer::newConnection, &server, [&] {
        QLocalSocket* socket = server.nextPendingConnection();
        auto buffer = std::make_shared<QByteArray>();
        QObject::connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
        QObject::connect(socket, &QLocalSocket::readyRead, socket, [&, socket, buffer] {
            *buffer += socket->readAll();
            const qsizetype head = buffer->indexOf("\r\n\r\n");
            if (head < 0) return;
            static const QRegularExpression length(QStringLiteral("Content-Length: *(\\d+)"), QRegularExpression::CaseInsensitiveOption);
            const auto m = length.match(QString::fromLatin1(buffer->left(head)));
            if (buffer->size() < head + 4 + (m.hasMatch() ? m.captured(1).toLongLong() : 0)) return;
            const QString path = QString::fromLatin1(buffer->split(' ').value(1));
            paths << path;
            heads << QString::fromLatin1(buffer->left(head));
            QByteArray status = "200 OK", reply;
            if (path == "/v1/models") reply = R"({"data":[{"id":"modele-local"}]})";
            else if (path == "/v1/chat/completions") {
                chats << QJsonDocument::fromJson(buffer->mid(head + 4)).object();
                const auto history = chats.last()["messages"].toArray();
                bool race = false, empty = false; // questions « Course ? » et « Vide ? », et leur relecture
                for (const auto& m : history) race |= m.toObject()["content"] == "Course ?", empty |= m.toObject()["content"] == "Vide ?";
                if (empty && ++emptyReplies == 1) // tour vide (réflexion seule), comme un raté passager d'OpenRouter
                    reply = "data: " + QJsonDocument(QJsonObject{{"choices", QJsonArray{QJsonObject{{"index", 0}, {"delta", QJsonObject{{"reasoning", "Hmm"}}},
                                                                                                    {"finish_reason", "stop"}}}}}).toJson(QJsonDocument::Compact) + "\n\n" + end;
                else if (empty) // avec les jetons et le coût, comme OpenRouter dans le dernier fragment
                    reply = chunk({{"content", "Pas vide."}}) +
                            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":90,\"completion_tokens\":10,\"total_tokens\":100,\"cost\":0.25}}\n\n" + end;
                else if (race) reply = chunk({{"content", "Après la course."}}) + end;
                else if (chats.size() <= script.size()) reply = script[chats.size() - 1];
                else status = "400 Bad Request", reply = R"({"error":{"code":400,"message":"contexte trop petit"}})";
            } else status = "404 Not Found", reply = R"({"error":{"message":"File Not Found","code":404}})";
            socket->write("HTTP/1.1 " + status + "\r\nConnection: close\r\nContent-Length: " + QByteArray::number(reply.size()) + "\r\n\r\n" + reply);
            socket->disconnectFromServer();
        });
    });
    const auto savedServer = Assistant::serverUrl(), savedModel = Assistant::model();
    const auto restore = qScopeGuard([&] { Assistant::setServerUrl(savedServer); Assistant::setModel(savedModel); });
    Assistant::setServerUrl("unix:" + socketPath);
    Assistant::setModel("modele-local");
    Assistant assistant(*ws);
    QString answer, error;
    QStringList tools, models;
    bool ended = false;
    QObject::connect(&assistant, &Assistant::modelsListed, [&](const QStringList& names) { models = names; ended = true; });
    QObject::connect(&assistant, &Assistant::textAdded, [&](const QString& t) { answer += t; });
    QObject::connect(&assistant, &Assistant::revising, [&] { answer.clear(); });
    QObject::connect(&assistant, &Assistant::toolCalled, [&](const QString& name, const QString& args, const QString&) { tools << name + args; });
    QObject::connect(&assistant, &Assistant::finished, [&] { ended = true; });
    QObject::connect(&assistant, &Assistant::failed, [&](const QString& e) { error = e; ended = true; });
    const auto wait = [&] {
        QElapsedTimer t;
        t.start();
        while (!ended && t.elapsed() < 10000) QApplication::processEvents(QEventLoop::AllEvents, 50);
        return std::exchange(ended, false);
    };
    assistant.ask("Pourquoi ?"); // sans lire la liste des modèles : cas d'un script
    bool ok = wait() && error.isEmpty() && answer == QStringLiteral("Réponse finale.") && paths.value(0) == "/api/chat" &&
              tools == QStringList{R"(disassemble{"address":"0x10"})", "debug_state{}"} && chats.size() == 3;
    if (ok) {
        QStringList ids, results;
        for (const auto& entry : chats[1]["messages"].toArray()) {
            const auto m = entry.toObject();
            for (const auto& c : m["tool_calls"].toArray()) {
                ids << c.toObject()["id"].toString();
                ok &= c.toObject()["function"].toObject()["arguments"].isString();
            }
            if (m["role"] == "tool") results << m["tool_call_id"].toString();
        }
        ok = ok && ids.size() == 2 && ids[0] != ids[1] && results == ids && !chats[1].contains("options") &&
             chats[0]["temperature"].toDouble() == 0.2; // serveur local : température basse imposée
    }
    assistant.ask("Et ensuite ?");
    ok = wait() && ok && error.contains("contexte trop petit") && !assistant.busy();
    // Sans clé, aucun en-tête d'autorisation ; avec une clé, elle accompagne chaque requête à ce serveur seulement,
    // et son fichier n'est lisible que par l'utilisateur.
    ok = ok && !heads.join('\n').contains("Authorization", Qt::CaseInsensitive);
    heads.clear();
    Assistant::setApiKey(" sk-essai ");
    assistant.listModels();
    ok = wait() && ok && models == QStringList{"modele-local"} && !heads.isEmpty();
    for (const QString& h : std::as_const(heads)) ok = ok && h.contains("Authorization: Bearer sk-essai\r\n", Qt::CaseInsensitive);
    const QString keyFile = QSettings(QSettings::IniFormat, QSettings::UserScope, QCoreApplication::organizationName(), "DollyDbg-keys").fileName();
#ifndef Q_OS_WIN
    ok = ok && QFile::permissions(keyFile) == (QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadUser | QFileDevice::WriteUser);
#endif
    // Liste des modèles et question en même temps, sur un serveur encore inconnu : les deux essaient Ollama et reçoivent
    // 404 ; la liste marque le serveur compatible OpenAI avant que la question ne revienne, qui doit être reposée.
    Assistant::setServerUrl("unix://" + socketPath); // autre adresse : serveur pas encore reconnu
    answer.clear(), error.clear(), paths.clear();
    int ends = 0;
    QObject::connect(&assistant, &Assistant::finished, [&] { ++ends; });
    assistant.listModels();
    assistant.ask("Course ?");
    {
        QElapsedTimer t;
        t.start();
        while (ends == 0 && error.isEmpty() && t.elapsed() < 10000) QApplication::processEvents(QEventLoop::AllEvents, 50);
    }
    if (answer != QStringLiteral("Après la course.")) {
        ok = false;
        std::fprintf(stderr, "\nCourse liste/question : erreur '%s', réponse '%s', chemins '%s'\n", qPrintable(error), qPrintable(answer),
                     qPrintable(paths.join(' ')));
    }
    ended = false;
    // Tour vide : reposé tout seul, la réponse suivante s'affiche.
    answer.clear(), error.clear();
    ends = 0;
    QString reasoning;
    const auto reasoningConn = QObject::connect(&assistant, &Assistant::thinking, [&](const QString& t) { reasoning += t; });
    double reportedCost = 0;
    qint64 reportedTokens = 0;
    const auto usageConn = QObject::connect(&assistant, &Assistant::usageReported, [&](double c, qint64 t) { reportedCost = c, reportedTokens = t; });
    // Journal de séance : ouvert à la demande, il reçoit la question, la réflexion et la réponse.
    QTemporaryDir logDir;
    const QString logPath = logDir.filePath("sous-dossier/seance.log");
    assistant.setLogFile(logPath);
    assistant.ask("Vide ?");
    {
        QElapsedTimer t;
        t.start();
        while (ends == 0 && error.isEmpty() && t.elapsed() < 10000) QApplication::processEvents(QEventLoop::AllEvents, 50);
    }
    QObject::disconnect(reasoningConn);
    QObject::disconnect(usageConn);
    assistant.setLogFile({});
    {
        QFile log(logPath);
        const QString text = log.open(QIODevice::ReadOnly) ? QString::fromUtf8(log.readAll()) : QString();
        if (!text.contains("question (") || !text.contains("Vide ?") || !text.contains(QStringLiteral("réflexion\nHmm")) ||
            !text.contains(QStringLiteral("réponse\nPas vide.")) || !assistant.logFile().isEmpty()) {
            ok = false;
            std::fprintf(stderr, "\nSession log incomplete:\n%s\n", qPrintable(text.right(600)));
        }
    }
    if (reportedCost < 0.25 || reportedTokens < 100) {
        ok = false;
        std::fprintf(stderr, "\nUsage not reported: cost %f, tokens %lld\n", reportedCost, reportedTokens);
    }
    if (answer != QStringLiteral("Pas vide.") || emptyReplies < 2 || reasoning != QStringLiteral("Hmm")) {
        ok = false;
        std::fprintf(stderr, "\nRéponse vide non reposée : erreur '%s', réponse '%s', tours vides %d, réflexion '%s'\n", qPrintable(error), qPrintable(answer),
                     emptyReplies, qPrintable(reasoning));
    }
    ended = false;
    Assistant::setServerUrl("http://127.0.0.1:1");
    ok = ok && Assistant::apiKey().isEmpty();
    // Services en ligne : leur température par défaut est gardée.
    for (const char* url : {"http://127.0.0.1:8080", "http://localhost:11434", "http://192.168.1.20:8080", "http://pc-salon:8080",
                            "http://ia.local:8080", "http://[::1]:8080"})
        if (Assistant::setServerUrl(url); Assistant::onlineServer()) ok = false, std::fprintf(stderr, "\nlocal pris pour en ligne : %s\n", url);
    for (const char* url : {"https://openrouter.ai/api", "https://api.anthropic.com", "http://8.8.8.8:8080"})
        if (Assistant::setServerUrl(url); !Assistant::onlineServer()) ok = false, std::fprintf(stderr, "\nen ligne pris pour local : %s\n", url);
    Assistant::setServerUrl("unix:" + socketPath);
    Assistant::setApiKey(QString());
    ok = ok && Assistant::apiKey().isEmpty();
    if (!ok)
        std::fprintf(stderr, "\nAssistant OpenAI : erreur '%s', réponse '%s', outils '%s', chemins '%s', modèles '%s'\n", qPrintable(error),
                     qPrintable(answer), qPrintable(tools.join(' ')), qPrintable(paths.join(' ')), qPrintable(models.join(' ')));
    return ok;
}

// Comparaison hexadécimale : « précédente » et « suivante » parcourent toutes les plages dans les deux sens.
static bool testHexCompare(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    if (!ws) return false;
    HexHub* hub = HexHub::of(*ws);
    QByteArray a(4096, 0), b = a;
    for (int i : {0x100, 0x101, 0x102, 0x103, 0x400, 0x800, 0x801}) b[i] = 1;
    HexDocument* da = hub->newDocument("compare-a", a);
    HexDocument* db = hub->newDocument("compare-b", b);
    std::unique_ptr<QWidget> tool(createHexCompareTool(*ws));
    tool->resize(1200, 500);
    tool->show();
    QApplication::processEvents();
    bool ok = false;
    const auto combos = tool->findChildren<QComboBox*>();
    auto* previous = tool->findChild<QPushButton*>("comparePrevious");
    auto* next = tool->findChild<QPushButton*>("compareNext");
    if (combos.size() >= 2 && previous && next) {
        combos[0]->setCurrentIndex(combos[0]->findText(da->title()));
        combos[1]->setCurrentIndex(combos[1]->findText(db->title()));
        const auto editors = tool->findChildren<HexEditor*>();
        ok = editors.size() == 2;
        const auto at = [&](QPushButton* button, uint64_t begin, uint64_t end) {
            button->click();
            for (auto* e : editors)
                if (e->selectionBegin() != begin || e->selectionEnd() != end) {
                    std::fprintf(stderr, "\nHex compare: %s at %llx-%llx, expected %llx-%llx", qPrintable(button->objectName()),
                                 static_cast<unsigned long long>(e->selectionBegin()), static_cast<unsigned long long>(e->selectionEnd()),
                                 static_cast<unsigned long long>(begin), static_cast<unsigned long long>(end));
                    return false;
                }
            return true;
        };
        ok = ok && at(next, 0x100, 0x104) && at(next, 0x400, 0x401) && at(next, 0x800, 0x802) && at(previous, 0x400, 0x401) &&
             at(previous, 0x100, 0x104) && at(next, 0x400, 0x401);
    }
    // Troisième fichier : une vue de plus, ses différences entrent dans le parcours, les taux par paire s'affichent.
    QByteArray c = a;
    c[0x900] = 1;
    HexDocument* dc = hub->newDocument("compare-c", c);
    if (ok && combos.size() >= 3) {
        combos[2]->setCurrentIndex(combos[2]->findText(dc->title()));
        const auto editors = tool->findChildren<HexEditor*>();
        bool rates = false;
        for (auto* label : tool->findChildren<QLabel*>()) rates = rates || (label->text().contains("A/C") && label->text().contains("B/C"));
        ok = editors.size() == 3 && rates;
        for (int i = 0; i < 4; ++i) next->click();
        for (auto* e : editors) ok = ok && e->selectionBegin() == 0x900 && e->selectionEnd() == 0x901;
        if (const QString grab = qEnvironmentVariable("DOLLYDBG_GRAB"); !grab.isEmpty()) tool->grab().save(grab + "/compare3.png");
        if (!ok) std::fprintf(stderr, "\nHex compare: troisième fichier (%d vues)", int(editors.size()));
    } else ok = false;
    tool.reset();
    for (HexDocument* d : {da, db, dc}) hub->closeDocument(d, &window);
    return ok;
}

// Report de changements : l'exemple donne cinq changements, retrouvés 24 octets plus loin dans la cible.
static bool testHexReport(MainWindow& window)
{
    auto fail = [](const char* what) {
        std::fprintf(stderr, "\nReport hexa : %s\n", what);
        return false;
    };
    auto* ws = window.findChild<Workspace*>();
    if (!ws) return false;
    HexHub* hub = HexHub::of(*ws);
    const auto before = hub->files();
    auto wait = [](const std::function<bool()>& done) {
        QElapsedTimer t;
        t.start();
        while (!done() && t.elapsed() < 20000) QApplication::processEvents(QEventLoop::AllEvents, 20);
        return done();
    };
    std::unique_ptr<QWidget> tool(createHexReportTool(*ws));
    tool->resize(1300, 700);
    tool->show();
    auto* example = tool->findChild<QPushButton*>("reportExample");
    auto* apply = tool->findChild<QPushButton*>("reportApply");
    auto* next = tool->findChild<QPushButton*>("reportNext");
    auto* manual = tool->findChild<QPushButton*>("reportManual");
    auto* table = tool->findChild<QTableView*>("reportChanges");
    auto* candidates = tool->findChild<QTreeWidget*>("reportCandidates");
    if (!example || !apply || !next || !manual || !table || !candidates) return fail("interface");
    example->click();
    QList<HexDocument*> opened;
    for (HexDocument* d : hub->files())
        if (!before.contains(d)) opened << d;
    const auto close = qScopeGuard([&] {
        tool.reset();
        for (HexDocument* d : opened) {
            while (d->dirty() && d->history().canUndo()) d->history().undo(nullptr);
            hub->closeDocument(d, &window);
        }
    });
    if (opened.size() != 3) return fail("exemple");
    auto cell = [&](int row, int column) { return table->model()->index(row, column).data().toString(); };
    const QString waiting = QObject::tr("En attente");
    if (table->model()->rowCount() != 5) return fail("nombre de changements");
    if (!wait([&] {
            for (int row = 0; row < 5; ++row)
                if (cell(row, 6) == waiting || cell(row, 6).isEmpty()) return false;
            return true;
        }))
        return fail("analyse de la cible");
    if (cell(0, 4) != "0x00000048" || cell(0, 6) != QObject::tr("Conforme à A") || cell(1, 5) != QObject::tr("%1 %").arg(100) ||
        cell(2, 6) != QObject::tr("Déjà modifié") || cell(3, 6) != QObject::tr("Valeur différente") || cell(4, 6) != QObject::tr("Ambigu"))
        return fail("positions ou états");
    HexEditor* views[3] = {};
    for (auto* e : tool->findChildren<HexEditor*>())
        for (int i = 0; i < 3; ++i)
            if (e->document() == opened[i]) views[i] = e;
    if (!views[0] || !views[1] || !views[2]) return fail("vues");
    // Chaque vue montre sa propre adresse ; A et B ne se modifient pas d'ici.
    if (views[0]->selectionBegin() != 0x30 || views[0]->selectionEnd() != 0x34 || views[2]->selectionBegin() != 0x48 || views[2]->selectionEnd() != 0x4C ||
        !views[0]->readOnly() || !views[1]->readOnly() || views[2]->readOnly())
        return fail("sélection des vues");
    if (const QString grab = qEnvironmentVariable("DOLLYDBG_GRAB"); !grab.isEmpty()) tool->grab().save(grab + "/report.png");
    if (!apply->isEnabled()) return fail("bouton Appliquer");
    apply->click(); // emplacement sûr : pas de confirmation
    if (opened[2]->read(0x48, 4) != std::vector<uint8_t>{'E', 'D', 'I', 'T'} || opened[0]->dirty() || opened[1]->dirty()) return fail("application");
    if (!wait([&] { return cell(0, 6) == QObject::tr("Déjà modifié"); }) || apply->isEnabled()) return fail("état après application");
    // Changement ambigu : deux emplacements de même score ; le curseur de C en désigne un troisième, à la main.
    for (int i = 0; i < 4; ++i) next->click();
    if (table->currentIndex().row() != 4 || candidates->topLevelItemCount() != 2 || views[2]->selectionBegin() != 24 + 475) return fail("emplacements proposés");
    views[2]->gotoOffset(0x10);
    manual->click();
    if (candidates->topLevelItemCount() != 3 || candidates->currentItem() != candidates->topLevelItem(2) ||
        candidates->currentItem()->text(0) != "0x00000010")
        return fail("position manuelle");
    opened[2]->history().undo(nullptr);
    if (!wait([&] { return cell(0, 6) == QObject::tr("Conforme à A"); })) return fail("annulation");
    return true;
}

// Recherche hexa par similitude : motif approché, classé par score, dans tous les fichiers ouverts.
static bool testHexSimilarSearch(MainWindow& window)
{
    auto* ws = window.findChild<Workspace*>();
    if (!ws) return false;
    HexHub* hub = HexHub::of(*ws);
    HexDocument* first = hub->newDocument("similar-a", QByteArray("....ABXD....ABCD"));
    HexDocument* second = hub->newDocument("similar-b", QByteArray("ABCDABCD....zzzzzz"));
    QSettings settings;
    const QVariant savedKind = settings.value("hex/search/kind"), savedQuery = settings.value("hex/search/query");
    const auto restore = qScopeGuard([&] {
        settings.setValue("hex/search/kind", savedKind);
        settings.setValue("hex/search/query", savedQuery);
        for (HexDocument* d : {first, second}) hub->closeDocument(d, &window);
    });
    auto wait = [](const std::function<bool()>& done) {
        QElapsedTimer t;
        t.start();
        while (!done() && t.elapsed() < 20000) QApplication::processEvents(QEventLoop::AllEvents, 20);
        return done();
    };
    hub->setActive(hub->editorFor(first));
    std::unique_ptr<QWidget> search(createHexSearchTool(*ws));
    auto* kind = search->findChild<QComboBox*>();
    auto* query = search->findChild<QLineEdit*>("hexSearchQuery");
    auto* similarity = search->findChild<QSpinBox*>("hexSearchSimilarity");
    auto* everywhere = search->findChild<QCheckBox*>("hexSearchAllFiles");
    auto* all = search->findChild<QPushButton*>("hexFindAll");
    auto* results = search->findChild<QTreeWidget*>();
    if (!kind || !query || !similarity || !everywhere || !all || !results) return false;
    kind->setCurrentIndex(0);
    query->setText("41 42 43 44");
    similarity->setValue(75);
    all->click();
    bool ok = wait([&] { return results->topLevelItemCount() == 2; }) && results->topLevelItem(0)->text(2) == QObject::tr("%1 %").arg(100) &&
              results->topLevelItem(1)->text(2) == QObject::tr("%1 %").arg(75) && first->hits() == std::vector<uint64_t>{4, 12};
    if (!ok) std::fprintf(stderr, "\nRecherche par similitude : %d résultat(s)\n", results->topLevelItemCount());
    // Tous les fichiers ouverts : les deux occurrences exactes de l'autre fichier s'ajoutent.
    everywhere->setChecked(true);
    all->click();
    ok = ok && wait([&] { return second->hits() == std::vector<uint64_t>{0, 4}; }) && results->topLevelItemCount() >= 4;
    if (!ok) std::fprintf(stderr, "\nTous les fichiers : %d résultat(s), %d dans le second\n", results->topLevelItemCount(), int(second->hits().size()));
    // Blocs communs aux fichiers ouverts, à la même adresse (ces deux-là n'ont que « D.... » en 7).
    if (hub->files().size() == 2) {
        kind->setCurrentIndex(kind->count() - 1);
        query->setText("4");
        all->click();
        ok = ok && wait([&] { return results->topLevelItemCount() == 1 && results->topLevelItem(0)->text(0) == QString::fromUtf8("0x7 – 0xB"); });
        if (!ok)
            std::fprintf(stderr, "\nBlocs communs : %d bloc(s), « %s »\n", results->topLevelItemCount(),
                         results->topLevelItemCount() ? qPrintable(results->topLevelItem(0)->text(0)) : "");
    }
    return ok;
}

// Fichiers trop gros pour la mémoire (creux : ils n'occupent presque rien sur le disque).
static bool testLargeHexFile(MainWindow& window)
{
    auto fail = [](const char* what) {
        std::fprintf(stderr, "Gros fichier hexa : %s\n", what);
        return false;
    };
    auto* ws = window.findChild<Workspace*>();
    QTemporaryDir dir;
    if (!ws || !dir.isValid()) return fail("préparation");
    HexHub* hub = HexHub::of(*ws);
    auto wait = [](const std::function<bool()>& done) {
        QElapsedTimer t;
        t.start();
        while (!done() && t.elapsed() < 30000) QApplication::processEvents(QEventLoop::AllEvents, 20);
        return done();
    };
    auto make = [&](const QString& name, qint64 size, const QList<std::pair<qint64, QByteArray>>& parts) {
        QFile f(dir.filePath(name));
        bool ok = f.open(QIODevice::WriteOnly) && f.resize(size);
        for (const auto& [at, bytes] : parts) ok = ok && f.seek(at) && f.write(bytes) == bytes.size();
        return ok;
    };
    auto type = [](HexEditor* e, int key, const QString& text) {
        QKeyEvent press(QEvent::KeyPress, key, Qt::NoModifier, text);
        QApplication::sendEvent(e, &press);
    };
    QString error;

#ifndef _WIN32
    // 40 Gio : plus de lignes que n'en compte la barre de défilement.
    const qint64 huge = 40LL << 30;
    if (!make("huge.bin", huge, {{huge - 1, "Z"}})) return fail("création (40 Gio)");
    auto* h = hub->openFile(dir.filePath("huge.bin"), &error);
    auto* he = h ? hub->editorFor(h) : nullptr;
    if (!he || he->readOnly() || !h->file()->streamed()) return fail("ouverture (40 Gio)");
    auto* bar = he->verticalScrollBar();
    const uint64_t bpr = static_cast<uint64_t>(he->bytesPerRow());
    bar->setValue(bar->maximum());
    const uint64_t bottom = he->topOffset();
    if (bottom + 4096 < uint64_t(huge) || bottom >= uint64_t(huge)) return fail("bas du fichier");
    bar->setValue(bar->maximum() / 2);
    if (he->topOffset() < uint64_t(huge) / 2 - 4096 || he->topOffset() > uint64_t(huge) / 2 + 4096) return fail("milieu du fichier");
    const uint64_t deep = 37ull << 30;
    he->gotoOffset(deep);
    const uint64_t top = he->topOffset();
    QWheelEvent wheel({5, 50}, he->mapToGlobal(QPointF(5, 50)), {}, {0, -40}, Qt::NoButton, Qt::NoModifier, Qt::NoScrollPhase, false);
    QApplication::sendEvent(he->viewport(), &wheel);
    if (top > deep || top + 4096 < deep || he->topOffset() != top + bpr) return fail("molette ligne par ligne");
    type(he, Qt::Key_A, "a");
    type(he, Qt::Key_B, "b");
    if (h->read(deep, 1) != std::vector<uint8_t>{0xAB} || !h->dirty()) return fail("saisie");
    QElapsedTimer clock;
    clock.start();
    if (!hub->saveDocument(h, &window) || h->dirty() || clock.elapsed() > 2000) return fail("enregistrement sur place");
    QFile check(dir.filePath("huge.bin"));
    if (!check.open(QIODevice::ReadOnly) || !check.seek(qint64(deep)) || check.read(1) != "\xAB" || check.size() != huge) return fail("octet sur le disque");
    he->selectAll();
    he->deleteSelection();
    if (h->source().size()) return fail("tout supprimer");
    he->undo();
    if (h->source().size() != uint64_t(huge) || h->read(deep, 1) != std::vector<uint8_t>{0xAB} || h->dirty()) return fail("annuler la suppression");
    if (!hub->closeDocument(h, &window)) return fail("fermeture (40 Gio)");
#endif

    const qint64 size = 300LL << 20, far = 290LL << 20;
    if (!make("a.bin", size, {{1000, "needle"}, {far, "needle"}}) || !make("b.bin", size, {{1000, "needle"}, {far, "nEEdle"}})) return fail("création");
    auto* a = hub->openFile(dir.filePath("a.bin"), &error);
    auto* b = hub->openFile(dir.filePath("b.bin"), &error);
    if (!a || !b) return fail("ouverture");
    hub->showDocument(a);
    hub->setActive(hub->editorFor(a));

    QSettings settings;
    const QVariant savedKind = settings.value("hex/search/kind"), savedQuery = settings.value("hex/search/query");
    const auto restore = qScopeGuard([&] {
        settings.setValue("hex/search/kind", savedKind);
        settings.setValue("hex/search/query", savedQuery);
    });
    settings.setValue("hex/search/kind", 0);
    std::unique_ptr<QWidget> search(createHexSearchTool(*ws));
    search->findChild<QLineEdit*>("hexSearchQuery")->setText("6E 65 65 64 6C 65");
    auto* results = search->findChild<QTreeWidget*>();
    search->findChild<QPushButton*>("hexFindAll")->click();
    if (results->topLevelItemCount()) return fail("la recherche devrait être en arrière-plan");
    if (!wait([&] { return results->topLevelItemCount() == 2; }) || a->hits() != std::vector<uint64_t>{1000, uint64_t(far)}) return fail("recherche");
    // Document modifié pendant la recherche : ses résultats, décalés, ne sont pas montrés.
    a->setHits({}, 0);
    search->findChild<QPushButton*>("hexFindAll")->click();
    if (!a->insert(0, {1}, &error)) return fail("insertion");
    auto* cancel = [&]() -> QPushButton* {
        for (auto* button : search->findChildren<QPushButton*>())
            if (button->text() == QCoreApplication::translate("SearchTool", "Annuler")) return button;
        return nullptr;
    }();
    if (!cancel || !wait([&] { return cancel->isHidden(); }) || !a->hits().empty()) return fail("recherche périmée");
    a->history().undo(nullptr);

    std::unique_ptr<QWidget> compare(createHexCompareTool(*ws));
    compare->resize(1200, 500);
    compare->show();
    const auto combos = compare->findChildren<QComboBox*>();
    combos[0]->setCurrentIndex(combos[0]->findText(a->title()));
    combos[1]->setCurrentIndex(combos[1]->findText(b->title()));
    auto* next = compare->findChild<QPushButton*>("compareNext");
    const auto editors = compare->findChildren<HexEditor*>();
    if (editors.size() != 2) return fail("comparaison");
    if (!wait([&] {
            next->click();
            return editors[0]->selectionBegin() == uint64_t(far) + 1 && editors[0]->selectionEnd() == uint64_t(far) + 3;
        })) return fail("différence");
    compare.reset();

    // Exportation plus grande que la limite des opérations en mémoire, avec un octet inséré au début.
    if (!a->insert(0, {0x42}, &error)) return fail("insertion avant l'exportation");
    const QString out = dir.filePath("out.bin");
    if (!hub->editorFor(a)->exportRange(out, 0, uint64_t(size), &error)) return fail("exportation");
    QFile exported(out);
    if (!exported.open(QIODevice::ReadOnly) || exported.size() != size || exported.read(1) != "\x42" || !exported.seek(far + 1) ||
        exported.read(6) != "needle") return fail("contenu exporté");
    // Taille changée : copie complète, avec sa fenêtre de progression.
    if (!hub->saveDocument(a, &window) || a->dirty() || QFileInfo(a->path()).size() != size + 1) return fail("enregistrement complet");
    a->history().undo(nullptr);
    if (a->source().size() != uint64_t(size) || !a->dirty() || !hub->saveDocument(a, &window) || QFileInfo(a->path()).size() != size)
        return fail("annuler après l'enregistrement");
    return (hub->closeDocument(a, &window) && hub->closeDocument(b, &window)) || fail("fermeture");
}

// Mise à jour Windows : versions, lecture de la release GitHub, remplacement des fichiers et retour arrière.
static bool testUpdater()
{
    auto fail = [](const char* what) {
        qCritical("Updater: %s", what);
        return false;
    };
    if (!updater::isNewer("v0.5.10", "0.5.9") || updater::isNewer("v0.5.9", "0.5.9") || updater::isNewer("0.4", "0.5.9") ||
        updater::isNewer("nightly", "0.5.9"))
        return fail("version comparison");
    QString error;
    const auto r = updater::parseRelease(R"({"tag_name":"v1.2.3","html_url":"https://example.org/r","body":"notes","assets":[
        {"name":"DollyDbg-v1.2.3-x86_64.AppImage","browser_download_url":"https://example.org/a","size":1,"digest":"sha256:00"},
        {"name":"DollyDbg-v1.2.3-windows-x64.zip","browser_download_url":"https://example.org/w","size":42,"digest":"sha256:ABCD"},
        {"name":"DollyDbg-v1.2.3-windows-x64-setup.exe","browser_download_url":"https://example.org/s","size":7}]})",
                                         &error);
    if (!r || r->version != "1.2.3" || r->zip.url != "https://example.org/w" || r->zip.size != 42 || r->zip.sha256 != "abcd" ||
        r->setup.url != "https://example.org/s" || r->setup.size != 7 || !r->setup.sha256.isEmpty() ||
        r->pageUrl != "https://example.org/r" || r->notes != "notes")
        return fail("release parsing");
    if (updater::installedBySetup()) return fail("installed by setup outside Windows");
    if (updater::parseRelease("{}", &error) || error.isEmpty()) return fail("invalid release accepted");

    QTemporaryDir from, to;
    if (!from.isValid() || !to.isValid()) return false;
    auto write = [](const QString& path, const QByteArray& data) {
        QDir().mkpath(QFileInfo(path).absolutePath());
        QFile f(path);
        return f.open(QIODevice::WriteOnly) && f.write(data) == data.size();
    };
    auto read = [](const QString& path) {
        QFile f(path);
        return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray("<absent>");
    };
    const QDir src(from.path()), dst(to.path());
    if (!write(src.filePath("app.exe"), "new") || !write(src.filePath("plugins/p.dll"), "new p") ||
        !write(dst.filePath("app.exe"), "old") || !write(dst.filePath("keep.txt"), "keep"))
        return false;
    if (!updater::replaceInstallation(from.path(), to.path(), &error) || read(dst.filePath("app.exe")) != "new" ||
        read(dst.filePath("plugins/p.dll")) != "new p" || read(dst.filePath("keep.txt")) != "keep" ||
        read(dst.filePath(QStringLiteral("app.exe") + updater::OldSuffix)) != "old")
        return fail("replacement");
    updater::removeReplacedFiles(to.path());
    if (QFileInfo::exists(dst.filePath(QStringLiteral("app.exe") + updater::OldSuffix)) || read(dst.filePath("app.exe")) != "new")
        return fail("old files not removed");
    // Échec en cours de route (un fichier occupe la place d'un dossier) : tout est remis comme avant.
    if (!write(src.filePath("app.exe"), "newer") || !write(src.filePath("keep.txt/inside"), "x")) return false;
    if (updater::replaceInstallation(from.path(), to.path(), &error) || error.isEmpty() || read(dst.filePath("app.exe")) != "new" ||
        read(dst.filePath("keep.txt")) != "keep" || QFileInfo::exists(dst.filePath(QStringLiteral("app.exe") + updater::OldSuffix)))
        return fail("rollback");
    return true;
}

// Case « Compresser avec UPX » : trainer Linux (stub compressé avant l'ajout de la configuration) et Windows
// (fichier compressé après coup) ; la configuration reste lisible et le fichier rétrécit.
static bool testUpxCompression()
{
    auto fail = [](const char* what) {
        std::fprintf(stderr, "UPX: %s\n", what);
        return false;
    };
    // UPX 5 ou plus récent (celui des versions officielles) : un UPX plus ancien installé sur la machine n'est pas
    // celui que DollyDbg fournit, le test ne le juge pas.
    const QString upxExe = upx::find();
    QProcess version;
    if (!upxExe.isEmpty()) {
        version.start(upxExe, {QStringLiteral("--version")});
        version.waitForFinished(5000);
    }
    const QByteArray v = version.readAllStandardOutput();
    if (upxExe.isEmpty() || !v.startsWith("upx ") || v.mid(4, 1).toInt() < 5) {
        std::fprintf(stderr, "UPX: absent ou trop ancien (%s), compression non testée\n", v.left(20).constData());
        return true;
    }
    QTemporaryDir dir;
    if (!dir.isValid()) return false;
    auto* target = new QLineEdit(QStringLiteral("game"));
    StubForm form(QStringLiteral("Trainer"), QStringLiteral("Essai"), QStringLiteral("Processus :"), target, QStringLiteral("trainer"), dir.path());
    auto* box = form.findChild<QCheckBox*>(QStringLiteral("upxCompress"));
    if (!box || box->isChecked()) return fail("checkbox missing or checked by default");
    box->setChecked(true);
    cm::TrainerConfig cfg;
    cfg.title = "Essai UPX";
    cfg.processName = "game";
    for (const bool windows : {false, true}) {
        // Stub Windows non construit (sans MinGW) : form.stub() ouvrirait un message que personne ne fermerait.
        if (windows && !QFileInfo::exists(StubForm::stubDirectory() + "/trainer-stub-windows.exe")) continue;
        form.setWindows(windows);
        const std::string stub = form.stub();
        if (stub.empty()) return fail("stub");
        const QString out = dir.filePath(windows ? QStringLiteral("t.exe") : QStringLiteral("t"));
        std::string err;
        if (!cm::buildTrainer(stub, QDir::toNativeSeparators(out).toStdString(), cfg, &err)) return fail(err.c_str());
        const QString note = form.finishCompression(out);
        const qint64 size = QFileInfo(out).size();
        const qint64 plain = QFileInfo(StubForm::stubDirectory() + (windows ? "/trainer-stub-windows.exe" : "/trainer-stub-linux")).size();
        const auto back = cm::loadEmbeddedTrainer(out.toStdString());
        // Message traduit (anglais en test) : la taille suffit à montrer la compression.
        if (note.isEmpty() || size <= 0 || size >= plain || !back || back->title != cfg.title ||
            back->processName != "game") {
            std::fprintf(stderr, "UPX: %s: note « %s », %lld / %lld octets\n", windows ? "windows" : "linux", qPrintable(note), size, plain);
            return false;
        }
        if (!windows) {
            QProcess run; // le stub compressé démarre et lit sa configuration (pas de processus « game » : il attend)
            run.start(out, {QStringLiteral("--console")});
            if (!run.waitForStarted(5000)) return fail("packed linux trainer does not start");
            QThread::msleep(500);
            const bool alive = run.state() == QProcess::Running;
            run.kill();
            run.waitForFinished(3000);
            if (!alive && run.exitCode() != 0) return fail("packed linux trainer exited");
        }
    }
    // Sans case cochée : rien n'est compressé, pas de remarque.
    box->setChecked(false);
    form.setWindows(false);
    if (form.stub() != QDir::toNativeSeparators(StubForm::stubDirectory() + "/trainer-stub-linux").toStdString() ||
        !form.finishCompression(dir.filePath("t")).isEmpty())
        return fail("unchecked box still compresses");
    return true;
}

// Signature UPX modifiée, effacée, sections renommées : reconnu comme compressé, réparé à l'octet près, et accepté par
// upx -d. ELF et PE (stubs des trainers).
static bool testUpxRepair()
{
    auto fail = [](const QString& what) {
        std::fprintf(stderr, "UPX repair: %s\n", qPrintable(what));
        return false;
    };
    const QString upxExe = upx::find();
    if (upxExe.isEmpty()) return true;
    QTemporaryDir dir;
    if (!dir.isValid()) return false;
    auto load = [](const QString& path) {
        QFile f(path);
        return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
    };
    auto save = [](const QString& path, const QByteArray& data) {
        QFile f(path);
        return f.open(QIODevice::WriteOnly) && f.write(data) == data.size();
    };
    for (const bool pe : {false, true}) {
        const QString stub = StubForm::stubDirectory() + (pe ? "/trainer-stub-windows.exe" : "/trainer-stub-linux");
        if (pe && !QFileInfo::exists(stub)) continue; // sans MinGW
        const QString packedPath = dir.filePath("packed"), altered = dir.filePath("altered"), out = dir.filePath("out");
        QFile::remove(packedPath);
        QString error;
        if (!upx::run(upxExe, {"-q", "-1", "-o", packedPath, stub}, &error)) return fail(error);
        const QByteArray packed = load(packedPath), plain = load(stub);
        QByteArray same = packed, clear = plain;
        if (!repairUpxHeader(same).isEmpty() || same != packed) return fail("intact packed file changed");
        if (!repairUpxHeader(clear).isEmpty() || clear != plain || !detectPacker(stub).isEmpty()) return fail("plain file taken for UPX");
        std::vector<std::pair<QString, QByteArray>> cases;
        cases.emplace_back("CMK!", QByteArray(packed).replace("UPX!", "CMK!"));
        if (pe) {
            cases.emplace_back("00 00 00 00", QByteArray(packed).replace("UPX!", QByteArray(4, '\0')));
            cases.emplace_back(".text, .data", QByteArray(packed).replace(QByteArray("UPX0\0", 5), ".text").replace(QByteArray("UPX1\0", 5), ".data"));
            cases.emplace_back("CMK!, .text, .data", QByteArray(cases.back().second).replace("UPX!", "CMK!"));
        }
        for (auto& [expected, data] : cases) {
            if (!save(altered, data)) return fail("write");
            if (detectPacker(altered) != "UPX") return fail("not detected: " + expected);
            QFile::remove(out);
            if (upx::run(upxExe, {"-q", "-d", "-o", out, altered}, &error)) return fail("upx accepts the altered file: " + expected);
            if (const QString found = repairUpxHeader(data); found != expected) return fail("reported " + found + ", expected " + expected);
            if (data != packed) return fail("not restored: " + expected);
            QFile::remove(out);
            if (!save(altered, data) || !upx::run(upxExe, {"-q", "-d", "-o", out, altered}, &error)) return fail("upx -d: " + error);
        }
    }
    return true;
}

int runUiAppearanceTest(QApplication& app, const QString& elfPath)
{
    QTemporaryDir settings;
    if (!settings.isValid()) return 1;
    app.setProperty("dollydbg.sessionsDir", settings.path());
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    QSettings().setValue("ui/fontSize", 12);
    QSettings().setValue("ui/highContrast", true);
    theme::apply(app);
    MainWindow window;
    window.show();
    QTimer::singleShot(0, &window, [&] {
        // Chaque étape annoncée sur stderr (non tamponnée) : un test qui bloque se voit dans le journal de la CI.
        const std::vector<std::pair<const char*, std::function<bool()>>> steps = {
            {"testTitleBar", [&] { return testTitleBar(window); }},
            {"testAppearance", [&] { return testAppearance(window); }},
            {"testCenterTools", [&] { return testCenterTools(window); }},
            {"testKeyboardAccess", [&] { return testKeyboardAccess(window); }},
            {"testCalculator", [&] { return testCalculator(window); }},
            {"testLuaConsole", [&] { return testLuaConsole(window); }},
            {"testLuaFiles", [&] { return testLuaFiles(window); }},
            {"testSaveShortcut", [&] { return testSaveShortcut(window); }},
            {"testPngEncoder", [&] { return testPngEncoder(); }},
            {"testStubPaths", [&] { return testStubPaths(); }},
            {"testOfflineElf", [&] { return testOfflineElf(window, qEnvironmentVariable("TESTGAME"), "takeDamage(Player*, int)"); }},
            {"testTraceDialog", [&] { return testTraceDialog(); }},
            {"testUpdater", [&] { return testUpdater(); }},
            {"testUpxCompression", [&] { return testUpxCompression(); }},
            {"testUpxRepair", [&] { return testUpxRepair(); }},
            {"testHexCompare", [&] { return testHexCompare(window); }},
            {"testHexReport", [&] { return testHexReport(window); }},
            {"testHexSimilarSearch", [&] { return testHexSimilarSearch(window); }},
            {"testLargeHexFile", [&] { return testLargeHexFile(window); }},
            {"testAssistantOpenAi", [&] { return testAssistantOpenAi(window); }},
            {"testServerDialog", [&] { return testServerDialog(); }},
            {"testModelPrices", [&] { return testModelPrices(); }},
            {"testAssistantPanel", [&] { return testAssistantPanel(window); }},
            {"testAssistantLoop", [&] { return testAssistantLoop(window); }},
            {"testScriptAssistant", [&] { return testScriptAssistant(window); }},
            {"testDebugPage", [&] { return testDebugPage(window); }},
            {"testOtherPages", [&] { return testOtherPages(window); }},
            {"testReadingAids", [&] { return testReadingAids(window); }},
            {"testClassDetails", [&] { return testClassDetails(window); }},
            {"testDelphiClasses", [&] { return testDelphiClasses(window); }},
            {"testDelayedImport", [&] { return testDelayedImport(window); }},
            {"testProgramPanels", [&] { return testProgramPanels(window); }},
            {"testProgramStudy", [&] { return testProgramStudy(window); }},
            {"testDecompiler", [&] { return testDecompiler(window); }},
            {"testRestartAndClose", [&] { return testRestartAndClose(window); }},
            {"testLab", [&] { return testLab(window); }},
            {"testCrackButton", [&] { return testCrackButton(window); }},
            {"testAssistantMarkdown", [&] { return testAssistantMarkdown(); }},
            {"testDialogNames", [&] { return testDialogNames(window); }},
            {"testLocalModels", [&] { return testLocalModels(); }},
        };
        bool ok = true;
        if (elfPath.isEmpty()) {
            QElapsedTimer clock;
            for (const auto& [name, run] : steps) {
                std::fprintf(stderr, "[self-test] %s\n", name);
                clock.start();
                ok = run();
                std::fprintf(stderr, "[self-test] %s : %s (%lld ms)\n", name, ok ? "ok" : "ÉCHEC", static_cast<long long>(clock.elapsed()));
                if (!ok) break;
            }
        } else {
            ok = testOfflineElf(window, elfPath, qEnvironmentVariable("DOLLYDBG_TEST_ELF_FUNCTION"));
        }
        settings.remove();
        // Comme le smoke test ADS, quitter avant la destruction des conteneurs flottants hors écran.
        // _Exit et non exit : les routines de sortie de Qt détruiraient les conteneurs ADS laissés en
        // deleteLater par les changements de page, et Qt 6.8 vérifie toute la chaîne de focus à chaque
        // widget détruit (coût quadratique, plus de 20 s sur la CI).
        std::fflush(nullptr);
        std::_Exit(ok ? 0 : 1);
    });
    return app.exec();
}
