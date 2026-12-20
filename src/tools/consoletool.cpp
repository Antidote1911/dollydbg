#include "consoletool.h"

#include "luaengine.h"
#include "theme.h"
#include "workspace.h"

#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QListWidget>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScrollBar>
#include <QSettings>
#include <QSplitter>
#include <QTextBlock>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

extern "C" {
#include <lua.h>
}

ConsoleTool::ConsoleTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws), engine_(new LuaEngine(ws, this))
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(4, 4, 4, 4);
    lay->setSpacing(2);
    auto* files = new QHBoxLayout;
    auto* newBtn = theme::iconButton("new", tr("Nouveau script"));
    newBtn->setObjectName("newLua");
    auto* openBtn = theme::iconButton("open", tr("Ouvrir un script Lua sans l'exécuter (Ctrl+O)"));
    openBtn->setObjectName("openLua");
    openBtn->setText(tr("Ouvrir"));
    openBtn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    auto* saveBtn = theme::iconButton("save", tr("Enregistrer (Ctrl+S)"));
    saveBtn->setObjectName("saveLua");
    saveBtn->setText(tr("Enregistrer"));
    saveBtn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    auto* saveMenu = new QMenu(saveBtn);
    saveMenu->addAction(tr("Enregistrer sous…"), this, [this] { saveScript(true); });
    saveBtn->setMenu(saveMenu);
    saveBtn->setPopupMode(QToolButton::MenuButtonPopup);
    scriptName_ = new QLabel;
    scriptName_->setObjectName("Dim");
    scriptName_->setTextFormat(Qt::PlainText);
    scriptName_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    files->addWidget(newBtn);
    files->addWidget(openBtn);
    files->addWidget(saveBtn);
    files->addSpacing(6);
    files->addWidget(scriptName_, 1);
    lay->addLayout(files);

    auto* split = new QSplitter(Qt::Vertical);
    split->setChildrenCollapsible(false);
    auto* editor = new QWidget;
    auto* editorLayout = new QVBoxLayout(editor);
    editorLayout->setContentsMargins(0, 0, 0, 0);
    editorLayout->setSpacing(2);
    input_ = new QPlainTextEdit;
    input_->setObjectName("luaInput");
    input_->setAccessibleName(tr("Code Lua"));
    input_->setFont(theme::monospaceFont());
    input_->setPlaceholderText(tr("Code Lua — Entrée : exécuter, Maj+Entrée : nouvelle ligne, Tab : compléter, help() : l'API"));
    input_->installEventFilter(this);
    input_->setTabStopDistance(QFontMetricsF(input_->font()).horizontalAdvance(QStringLiteral("    ")));
    editorLayout->addWidget(input_);

    auto* bar = new QHBoxLayout;
    auto* runBtn = new QToolButton;
    runBtn->setObjectName("runLua");
    runBtn->setIcon(theme::icon("run"));
    runBtn->setText(tr("Exécuter"));
    runBtn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    runBtn->setToolTip(tr("Exécuter le code de l'éditeur (Ctrl+Entrée)"));
    auto* fileBtn = theme::iconButton("script", tr("Exécuter un fichier .lua…"));
    auto* startBtn = new QToolButton;
    startBtn->setText(tr("Démarrage"));
    startBtn->setPopupMode(QToolButton::InstantPopup);
    startBtn->setToolTip(tr("Scripts .lua exécutés au lancement de DollyDbg (dossier autorun, option --script)"));
    {
        auto* menu = new QMenu(startBtn);
        menu->addAction(tr("Ouvrir le dossier des scripts de démarrage"), this,
                        [] { QDesktopServices::openUrl(QUrl::fromLocalFile(LuaEngine::autorunDirectory())); });
        menu->addAction(tr("Exécuter les scripts de démarrage maintenant"), this, [this] { runStartupScripts({}); });
        startBtn->setMenu(menu);
    }
    auto* clearBtn = new QToolButton;
    clearBtn->setObjectName("clearLuaOutput");
    clearBtn->setText(tr("Effacer"));
    auto* resetBtn = new QToolButton;
    resetBtn->setText(tr("Réinitialiser"));
    resetBtn->setToolTip(tr("Arrête les minuteurs et repart d'un interpréteur neuf"));
    status_ = new QLabel;
    status_->setObjectName("Dim");
    bar->addWidget(runBtn);
    bar->addWidget(fileBtn);
    bar->addWidget(startBtn);
    bar->addStretch();
    bar->addWidget(status_);
    bar->addWidget(clearBtn);
    bar->addWidget(resetBtn);
    editorLayout->addLayout(bar);
    split->addWidget(editor);

    output_ = new QPlainTextEdit;
    output_->setObjectName("luaOutput");
    output_->setAccessibleName(tr("Sortie Lua"));
    output_->setReadOnly(true);
    output_->setFont(theme::monospaceFont());
    output_->setMaximumBlockCount(5000);
    output_->setPlaceholderText(tr("Lua %1 — help() pour la liste des fonctions.").arg(QLatin1String(LUA_VERSION_MAJOR "." LUA_VERSION_MINOR)));
    split->addWidget(output_);
    split->setStretchFactor(0, 1);
    split->setStretchFactor(1, 1);
    lay->addWidget(split, 1);
    connect(newBtn, &QToolButton::clicked, this, [this] {
        if (!confirmClose()) return;
        input_->clear();
        setScriptPath({});
    });
    connect(openBtn, &QToolButton::clicked, this, &ConsoleTool::openScript);
    connect(saveBtn, &QToolButton::clicked, this, [this] { saveScript(false); });
    connect(input_->document(), &QTextDocument::modificationChanged, this, &ConsoleTool::updateScriptName);
    updateScriptName();

    popup_ = new QListWidget(this);
    popup_->setWindowFlags(Qt::ToolTip | Qt::FramelessWindowHint);
    popup_->setFocusPolicy(Qt::NoFocus);
    popup_->setFont(theme::monospaceFont());
    popup_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    connect(popup_, &QListWidget::itemClicked, this, [this](QListWidgetItem* it) {
        insertCompletion(it->text());
        popup_->hide();
        input_->setFocus();
    });
    connect(&ws_, &Workspace::startupScriptsRequested, this, &ConsoleTool::runStartupScripts);

    engine_->output = [this](const QString& t, bool error) { append(t, error ? theme::Bad : theme::surfaces().Text); };
    connect(runBtn, &QToolButton::clicked, this, &ConsoleTool::execute);
    connect(fileBtn, &QToolButton::clicked, this, &ConsoleTool::runFile);
    connect(clearBtn, &QToolButton::clicked, output_, &QPlainTextEdit::clear);
    connect(resetBtn, &QToolButton::clicked, this, [this] {
        engine_->reset();
        append(tr("Interpréteur réinitialisé."), theme::surfaces().TextDim);
        updateStatus();
    });
    history_ = QSettings().value(QStringLiteral("console/history")).toStringList();
    historyPos_ = int(history_.size());
    updateStatus();
}

void ConsoleTool::append(const QString& text, const QColor& color)
{
    QTextCharFormat f;
    f.setForeground(color);
    QTextCursor c(output_->document());
    c.movePosition(QTextCursor::End);
    if (!output_->document()->isEmpty()) c.insertBlock();
    c.insertText(text, f);
    output_->verticalScrollBar()->setValue(output_->verticalScrollBar()->maximum());
}

void ConsoleTool::execute()
{
    const QString code = input_->toPlainText();
    if (code.trimmed().isEmpty()) return;
    if (history_.isEmpty() || history_.last() != code) history_.append(code);
    while (history_.size() > 200) history_.removeFirst();
    QSettings().setValue(QStringLiteral("console/history"), history_);
    historyPos_ = int(history_.size()) - 1;
    // Laisser le document, le curseur et la pile d'annulation intacts, même en cas d'erreur.
    input_->setFocus();
    engine_->run(code);
    updateStatus();
}

void ConsoleTool::updateScriptName()
{
    const QString name = scriptPath_.isEmpty() ? tr("Nouveau script") : QFileInfo(scriptPath_).fileName();
    scriptName_->setText(input_->document()->isModified() ? QStringLiteral("* ") + name : name);
    scriptName_->setToolTip(QDir::toNativeSeparators(scriptPath_));
}

void ConsoleTool::setScriptPath(const QString& path)
{
    scriptPath_ = path;
    if (!path.isEmpty()) QSettings().setValue("console/dir", QFileInfo(path).absolutePath());
    input_->document()->setModified(false);
    updateScriptName();
    input_->setFocus();
}

bool ConsoleTool::confirmClose()
{
    if (!input_->document()->isModified() || (scriptPath_.isEmpty() && input_->document()->isEmpty())) return true;
    const QString name = scriptPath_.isEmpty() ? tr("Nouveau script") : QFileInfo(scriptPath_).fileName();
    const auto choice = QMessageBox::question(this, tr("Console Lua"), tr("« %1 » a été modifié. Enregistrer les modifications ?").arg(name),
                                              QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel, QMessageBox::Save);
    return choice == QMessageBox::Discard || (choice == QMessageBox::Save && saveScript(false));
}

void ConsoleTool::openScript()
{
    const QString path = QFileDialog::getOpenFileName(this, tr("Ouvrir un script Lua"), QSettings().value("console/dir").toString(),
                                                      tr("Scripts Lua (*.lua);;Tous les fichiers (*)"));
    if (path.isEmpty() || !confirmClose()) return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        QMessageBox::warning(this, tr("Ouvrir un script Lua"), file.errorString());
        return;
    }
    const QByteArray bytes = file.readAll();
    if (file.error() != QFileDevice::NoError || bytes.contains('\0') || !bytes.isValidUtf8()) {
        QMessageBox::warning(this, tr("Ouvrir un script Lua"), tr("Impossible de lire %1.").arg(path));
        return;
    }
    input_->setPlainText(QString::fromUtf8(bytes));
    setScriptPath(path);
}

bool ConsoleTool::saveScript(bool saveAs)
{
    QString path = scriptPath_;
    if (path.isEmpty() || saveAs) {
        QFileDialog dialog(this, tr("Enregistrer le script Lua"), path.isEmpty() ? QSettings().value("console/dir").toString() : path,
                           tr("Scripts Lua (*.lua);;Tous les fichiers (*)"));
        dialog.setAcceptMode(QFileDialog::AcceptSave);
        dialog.setDefaultSuffix(QStringLiteral("lua"));
        if (dialog.exec() != QDialog::Accepted || dialog.selectedFiles().isEmpty()) return false;
        path = dialog.selectedFiles().first();
    }
    QSaveFile file(path);
    const QByteArray bytes = input_->toPlainText().toUtf8();
    if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size() || !file.commit()) {
        QMessageBox::warning(this, tr("Enregistrer le script Lua"), file.errorString());
        return false;
    }
    setScriptPath(path);
    return true;
}

void ConsoleTool::runFile()
{
    const QString path = QFileDialog::getOpenFileName(this, tr("Exécuter un script Lua"), QSettings().value("console/dir").toString(),
                                                      tr("Scripts Lua (*.lua);;Tous les fichiers (*)"));
    if (path.isEmpty()) return;
    QSettings().setValue("console/dir", QFileInfo(path).absolutePath());
    runPath(path);
}

bool ConsoleTool::runPath(const QString& path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        append(tr("Impossible de lire %1").arg(path), theme::Bad);
        return false;
    }
    const bool ok = engine_->run(QString::fromUtf8(f.readAll()), QFileInfo(path).fileName());
    updateStatus();
    return ok;
}

void ConsoleTool::runStartupScripts(const QStringList& files)
{
    QStringList paths;
    const QDir dir(LuaEngine::autorunDirectory());
    for (const QString& name : dir.entryList({QStringLiteral("*.lua")}, QDir::Files, QDir::Name)) paths << dir.filePath(name);
    paths << files;
    for (const QString& path : std::as_const(paths)) {
        const bool ok = runPath(path);
        ws_.log(ok ? tr("Script de démarrage exécuté : %1").arg(QFileInfo(path).fileName())
                   : tr("Script de démarrage en erreur : %1 (voir la console Lua)").arg(QFileInfo(path).fileName()));
    }
}

bool ConsoleTool::complete()
{
    QTextCursor c = input_->textCursor();
    const QString before = c.block().text().left(c.positionInBlock());
    static const QRegularExpression word(QStringLiteral("([A-Za-z_][A-Za-z0-9_]*(?:[.:][A-Za-z_][A-Za-z0-9_]*)*[.:]?)$"));
    const auto m = word.match(before);
    if (!m.hasMatch()) return false; // rien à compléter : Tab insère une tabulation
    // « 1.5 » ou « x2.y » : l'expression doit commencer un mot.
    const qsizetype start = m.capturedStart(1);
    if (start > 0 && (before[start - 1].isLetterOrNumber() || before[start - 1] == QLatin1Char('_'))) return false;
    const QString expr = m.captured(1);
    const auto list = engine_->completions(expr);
    completionPrefix_ = expr.section(QRegularExpression(QStringLiteral("[.:]")), -1);
    if (list.empty()) return true;
    functionNames_.clear();
    QStringList names;
    for (const auto& cand : list) {
        names << cand.name;
        if (cand.function) functionNames_ << cand.name;
    }
    if (names.size() == 1) {
        insertCompletion(names.front());
        popup_->hide();
        return true;
    }
    // Préfixe commun, puis la liste pour choisir.
    QString common = names.front();
    for (const QString& n : std::as_const(names)) {
        qsizetype i = 0;
        while (i < common.size() && i < n.size() && common[i] == n[i]) ++i;
        common.truncate(i);
    }
    if (common.size() > completionPrefix_.size()) {
        input_->insertPlainText(common.mid(completionPrefix_.size()));
        completionPrefix_ = common;
    }
    showCompletions(names);
    return true;
}

// Après une touche tapée pendant que la liste est ouverte : la liste suit le mot en cours.
void ConsoleTool::refreshCompletion()
{
    if (!popup_->isVisible()) return;
    const QTextCursor c = input_->textCursor();
    const QString before = c.block().text().left(c.positionInBlock());
    static const QRegularExpression word(QStringLiteral("([A-Za-z_][A-Za-z0-9_]*(?:[.:][A-Za-z_][A-Za-z0-9_]*)*[.:]?)$"));
    const auto m = word.match(before);
    if (!m.hasMatch()) {
        popup_->hide();
        return;
    }
    const QString expr = m.captured(1);
    completionPrefix_ = expr.section(QRegularExpression(QStringLiteral("[.:]")), -1);
    QStringList names;
    functionNames_.clear();
    for (const auto& cand : engine_->completions(expr)) {
        names << cand.name;
        if (cand.function) functionNames_ << cand.name;
    }
    if (names.isEmpty() || (names.size() == 1 && names.front() == completionPrefix_)) popup_->hide();
    else showCompletions(names);
}

void ConsoleTool::showCompletions(const QStringList& names)
{
    popup_->clear();
    popup_->addItems(names);
    popup_->setCurrentRow(0);
    const QFontMetrics fm(popup_->font());
    int w = 0;
    for (const QString& n : names) w = std::max(w, fm.horizontalAdvance(n));
    const int rows = std::min<int>(int(names.size()), 10);
    popup_->resize(w + 40, rows * popup_->sizeHintForRow(0) + 6);
    popup_->move(input_->viewport()->mapToGlobal(input_->cursorRect().bottomLeft() + QPoint(0, 2)));
    popup_->show();
}

void ConsoleTool::insertCompletion(const QString& name)
{
    QString text = name.mid(completionPrefix_.size());
    if (functionNames_.contains(name)) text += QLatin1Char('(');
    input_->insertPlainText(text);
    completionPrefix_ = name;
}

void ConsoleTool::updateStatus()
{
    const int n = engine_->timerCount();
    status_->setText(n ? tr("%n minuteur(s) actif(s)", nullptr, n) : QString());
}

bool ConsoleTool::eventFilter(QObject* obj, QEvent* e)
{
    // Dans l'éditeur Lua uniquement, ces touches visent le script plutôt que le processus ou la table.
    if (obj == input_ && (e->type() == QEvent::ShortcutOverride || e->type() == QEvent::KeyPress)) {
        auto* key = static_cast<QKeyEvent*>(e);
        if (key->matches(QKeySequence::Open) || key->matches(QKeySequence::Save) || key->matches(QKeySequence::SaveAs)) {
            e->accept();
            if (e->type() == QEvent::KeyPress && !key->isAutoRepeat()) {
                if (key->matches(QKeySequence::Open)) openScript();
                else saveScript(key->matches(QKeySequence::SaveAs));
            }
            return true;
        }
    }
    if (obj == input_ && e->type() == QEvent::FocusOut) // clic ailleurs : la liste se ferme (un clic dans la liste passe avant)
        QTimer::singleShot(150, this, [this] {
            if (!input_->hasFocus()) popup_->hide();
        });
    if (obj != input_ || e->type() != QEvent::KeyPress) return QWidget::eventFilter(obj, e);
    auto* k = static_cast<QKeyEvent*>(e);
    if (popup_->isVisible()) {
        switch (k->key()) {
        case Qt::Key_Up:
        case Qt::Key_Down: {
            const int n = popup_->count();
            popup_->setCurrentRow((popup_->currentRow() + (k->key() == Qt::Key_Down ? 1 : n - 1)) % n);
            return true;
        }
        case Qt::Key_Return:
        case Qt::Key_Enter:
        case Qt::Key_Tab:
            if (auto* it = popup_->currentItem()) insertCompletion(it->text());
            popup_->hide();
            return true;
        case Qt::Key_Escape: popup_->hide(); return true;
        default: QTimer::singleShot(0, this, &ConsoleTool::refreshCompletion); break; // après la frappe
        }
    }
    if ((k->key() == Qt::Key_Tab && !(k->modifiers() & (Qt::ControlModifier | Qt::AltModifier))) ||
        (k->key() == Qt::Key_Space && (k->modifiers() & Qt::ControlModifier))) {
        if (complete() || k->key() == Qt::Key_Space) return true;
    }
    const bool enter = k->key() == Qt::Key_Return || k->key() == Qt::Key_Enter;
    const bool multiLine = input_->blockCount() > 1;
    if (enter && (k->modifiers() & Qt::ControlModifier)) {
        execute();
        return true;
    }
    if (enter && !(k->modifiers() & Qt::ShiftModifier) && !multiLine) {
        execute();
        return true;
    }
    // Historique : seulement quand le curseur est sur la première / dernière ligne.
    if (scriptPath_.isEmpty() && (k->key() == Qt::Key_Up || k->key() == Qt::Key_Down) && !history_.isEmpty()) {
        const QTextCursor c = input_->textCursor();
        const bool first = c.blockNumber() == 0, last = c.blockNumber() == input_->document()->blockCount() - 1;
        if ((k->key() == Qt::Key_Up && first) || (k->key() == Qt::Key_Down && last)) {
            // Une flèche en bord de document ne doit pas écraser les retouches en cours.
            if (input_->document()->isEmpty()) historyPos_ = int(history_.size());
            else if (input_->toPlainText() != history_.value(historyPos_)) return QWidget::eventFilter(obj, e);
            const int next = std::clamp(historyPos_ + (k->key() == Qt::Key_Up ? -1 : 1), 0, int(history_.size()));
            if (next == historyPos_) return true;
            historyPos_ = next;
            input_->setPlainText(historyPos_ < history_.size() ? history_[historyPos_] : QString());
            input_->moveCursor(QTextCursor::End);
            return true;
        }
    }
    return QWidget::eventFilter(obj, e);
}

QWidget* createConsoleTool(Workspace& ws) { return new ConsoleTool(ws); }
