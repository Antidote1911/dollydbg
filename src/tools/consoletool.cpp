#include "consoletool.h"

#include "luaengine.h"
#include "theme.h"
#include "workspace.h"

#include <QFile>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QPlainTextEdit>
#include <QScrollBar>
#include <QSettings>
#include <QSplitter>
#include <QTextBlock>
#include <QToolButton>
#include <QVBoxLayout>

extern "C" {
#include <lua.h>
}

ConsoleTool::ConsoleTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws), engine_(new LuaEngine(ws, this))
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(4, 4, 4, 4);
    auto* bar = new QHBoxLayout;
    auto* runBtn = new QToolButton;
    runBtn->setIcon(theme::icon("run"));
    runBtn->setText(tr("Exécuter"));
    runBtn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    runBtn->setToolTip(tr("Exécuter le code de l'éditeur (Ctrl+Entrée)"));
    auto* fileBtn = new QToolButton;
    fileBtn->setIcon(theme::icon("open"));
    fileBtn->setToolTip(tr("Exécuter un fichier .lua…"));
    auto* clearBtn = new QToolButton;
    clearBtn->setText(tr("Effacer"));
    auto* resetBtn = new QToolButton;
    resetBtn->setText(tr("Réinitialiser"));
    resetBtn->setToolTip(tr("Arrête les minuteurs et repart d'un interpréteur neuf"));
    status_ = new QLabel;
    status_->setStyleSheet(QStringLiteral("color: %1").arg(theme::TextDim.name()));
    bar->addWidget(runBtn);
    bar->addWidget(fileBtn);
    bar->addStretch();
    bar->addWidget(status_);
    bar->addWidget(clearBtn);
    bar->addWidget(resetBtn);
    lay->addLayout(bar);

    auto* split = new QSplitter(Qt::Vertical);
    output_ = new QPlainTextEdit;
    output_->setReadOnly(true);
    output_->setFont(theme::monospaceFont());
    output_->setMaximumBlockCount(5000);
    input_ = new QPlainTextEdit;
    input_->setFont(theme::monospaceFont());
    input_->setPlaceholderText(tr("Code Lua — Entrée : exécuter, Maj+Entrée : nouvelle ligne, help() : l'API"));
    input_->installEventFilter(this);
    input_->setTabStopDistance(QFontMetricsF(input_->font()).horizontalAdvance(QStringLiteral("    ")));
    split->addWidget(output_);
    split->addWidget(input_);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 1);
    lay->addWidget(split, 1);

    engine_->output = [this](const QString& t, bool error) { append(t, error ? theme::Bad : theme::Text); };
    connect(runBtn, &QToolButton::clicked, this, &ConsoleTool::execute);
    connect(fileBtn, &QToolButton::clicked, this, &ConsoleTool::runFile);
    connect(clearBtn, &QToolButton::clicked, output_, &QPlainTextEdit::clear);
    connect(resetBtn, &QToolButton::clicked, this, [this] {
        engine_->reset();
        append(tr("Interpréteur réinitialisé."), theme::TextDim);
        updateStatus();
    });
    history_ = QSettings().value(QStringLiteral("console/history")).toStringList();
    historyPos_ = int(history_.size());
    append(tr("Lua %1 — help() pour la liste des fonctions.").arg(QLatin1String(LUA_VERSION_MAJOR "." LUA_VERSION_MINOR)), theme::TextDim);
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
    // Écho de la commande, comme dans un terminal.
    QString echo = code;
    echo.replace(QLatin1Char('\n'), QStringLiteral("\n  "));
    append(QStringLiteral("> ") + echo, theme::Accent);
    if (history_.isEmpty() || history_.last() != code) history_.append(code);
    while (history_.size() > 200) history_.removeFirst();
    QSettings().setValue(QStringLiteral("console/history"), history_);
    historyPos_ = int(history_.size());
    input_->clear();
    engine_->run(code);
    updateStatus();
}

void ConsoleTool::runFile()
{
    const QString path = QFileDialog::getOpenFileName(this, tr("Exécuter un script Lua"), QSettings().value("console/dir").toString(),
                                                      tr("Scripts Lua (*.lua);;Tous les fichiers (*)"));
    if (path.isEmpty()) return;
    QSettings().setValue("console/dir", QFileInfo(path).absolutePath());
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        append(tr("Impossible de lire %1").arg(path), theme::Bad);
        return;
    }
    append(tr("> exécution de %1").arg(QFileInfo(path).fileName()), theme::Accent);
    engine_->run(QString::fromUtf8(f.readAll()), QFileInfo(path).fileName());
    updateStatus();
}

void ConsoleTool::updateStatus()
{
    const int n = engine_->timerCount();
    status_->setText(n ? tr("%n minuteur(s) actif(s)", nullptr, n) : QString());
}

bool ConsoleTool::eventFilter(QObject* obj, QEvent* e)
{
    if (obj != input_ || e->type() != QEvent::KeyPress) return QWidget::eventFilter(obj, e);
    auto* k = static_cast<QKeyEvent*>(e);
    const bool enter = k->key() == Qt::Key_Return || k->key() == Qt::Key_Enter;
    const bool multiLine = input_->toPlainText().contains(QLatin1Char('\n'));
    if (enter && (k->modifiers() & Qt::ControlModifier)) {
        execute();
        return true;
    }
    if (enter && !(k->modifiers() & Qt::ShiftModifier) && !multiLine) {
        execute();
        return true;
    }
    // Historique : seulement quand le curseur est sur la première / dernière ligne.
    if ((k->key() == Qt::Key_Up || k->key() == Qt::Key_Down) && !history_.isEmpty()) {
        const QTextCursor c = input_->textCursor();
        const bool first = c.blockNumber() == 0, last = c.blockNumber() == input_->document()->blockCount() - 1;
        if ((k->key() == Qt::Key_Up && first) || (k->key() == Qt::Key_Down && last)) {
            historyPos_ = std::clamp(historyPos_ + (k->key() == Qt::Key_Up ? -1 : 1), 0, int(history_.size()));
            input_->setPlainText(historyPos_ < history_.size() ? history_[historyPos_] : QString());
            input_->moveCursor(QTextCursor::End);
            return true;
        }
    }
    return QWidget::eventFilter(obj, e);
}

QWidget* createConsoleTool(Workspace& ws) { return new ConsoleTool(ws); }
