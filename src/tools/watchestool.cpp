#include "watchestool.h"

#include "emptyhint.h"
#include "style.h"
#include "theme.h"
#include "types.hpp"
#include "watchexpression.h"
#include "workspace.h"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QKeyEvent>
#include <QLineEdit>
#include <QMenu>
#include <QTableWidget>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>

using namespace cm;

namespace {
enum Column { ExpressionColumn, ValueColumn, TypeColumn };
QString typeLabel(int type) { return type < 0 ? WatchesTool::tr("Automatique") : QString::fromUtf8(valueTypeLabel(static_cast<ValueType>(type))); }
QString key(const Workspace::Watch& w) { return QStringLiteral("%1\t%2").arg(w.type).arg(w.expression); }
} // namespace

WatchesTool::WatchesTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    auto* strip = new QWidget;
    strip->setObjectName("ToolBarStrip");
    strip->setAttribute(Qt::WA_StyledBackground);
    auto* bar = new QHBoxLayout(strip);
    bar->setContentsMargins(6, 4, 6, 4);
    bar->setSpacing(4);
    input_ = new QLineEdit;
    input_->setObjectName(QStringLiteral("watchInput"));
    input_->setPlaceholderText(tr("Expression à surveiller : rax, [rbx+10], joueur->vie…"));
    input_->setToolTip(tr("Les nombres sont en hexadécimal (#16 pour le décimal) ; [ ] lit la mémoire. Variables du programme : joueur->vie, monde.joueurs[2], *p, ((Player*)rdi)->vie."));
    type_ = new QComboBox;
    type_->addItem(typeLabel(-1), -1);
    for (const ValueType t : allValueTypes()) type_->addItem(typeLabel(static_cast<int>(t)), static_cast<int>(t));
    type_->setToolTip(tr("Comment lire la valeur"));
    type_->setAccessibleName(type_->toolTip());
    auto* add = theme::iconButton("add", tr("Ajouter l'expression"));
    bar->addWidget(input_, 1);
    bar->addWidget(type_);
    bar->addWidget(add);
    lay->addWidget(strip);

    table_ = new QTableWidget(0, 3);
    table_->setObjectName(QStringLiteral("watches"));
    table_->setAccessibleName(tr("Expressions surveillées"));
    table_->setHorizontalHeaderLabels({tr("Expression"), tr("Valeur"), tr("Type")});
    table_->verticalHeader()->hide();
    table_->verticalHeader()->setDefaultSectionSize(20);
    table_->setWordWrap(false);
    table_->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    table_->horizontalHeader()->setSectionResizeMode(ValueColumn, QHeaderView::Stretch);
    table_->horizontalHeader()->resizeSection(ExpressionColumn, 150);
    table_->horizontalHeader()->resizeSection(TypeColumn, 110);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setEditTriggers(QAbstractItemView::EditKeyPressed);
    table_->setAlternatingRowColors(true);
    table_->setFont(theme::monospaceFont());
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    table_->installEventFilter(this);
    lay->addWidget(table_, 1);
    new EmptyHint(table_, [] { return tr("Écrivez une expression ci-dessus : sa valeur sera relue à chaque arrêt.\nDans le CPU, un clic droit sur une instruction propose de surveiller la mémoire qu'elle lit ou écrit."); });

    auto submit = [this] {
        const QString text = input_->text().trimmed();
        if (text.isEmpty()) return;
        ws_.addWatch(text, type_->currentData().toInt());
        input_->clear();
    };
    connect(input_, &QLineEdit::returnPressed, this, submit);
    connect(add, &QToolButton::clicked, this, submit);
    connect(table_, &QWidget::customContextMenuRequested, this, &WatchesTool::showMenu);
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int row, int column) {
        if (column == ExpressionColumn) table_->editItem(table_->item(row, column));
        else if (const uint64_t a = table_->item(row, ValueColumn)->data(Qt::UserRole).toULongLong()) emit ws_.dataRequested(a);
    });
    connect(table_, &QTableWidget::itemChanged, this, [this](QTableWidgetItem* it) {
        if (filling_ || it->column() != ExpressionColumn) return;
        auto list = ws_.watches();
        if (it->row() >= list.size()) return;
        const QString text = it->text().trimmed();
        if (text.isEmpty()) list.removeAt(it->row());
        else list[it->row()].expression = text;
        // Après le retour de l'éditeur de la cellule : la table est reconstruite.
        QTimer::singleShot(0, this, [this, list] { ws_.setWatches(list); });
    });
    connect(&ws, &Workspace::watchesChanged, this, &WatchesTool::rebuild);
    connect(&ws, &Workspace::processChanged, this, &WatchesTool::rebuild);
    connect(&ws, &Workspace::stopStateChanged, this, [this](bool newStop) {
        if (newStop) {
            before_ = atStop_;
            atStop_.clear(); // panneau caché : pas relevé à cet arrêt
        }
        refresh();
    });
    connect(&ws, &Workspace::analysisFinished, this, &WatchesTool::refresh);
    connect(&ws, &Workspace::labelsChanged, this, &WatchesTool::refresh);
    live_.setInterval(500);
    connect(&live_, &QTimer::timeout, this, [this] {
        if (ws_.isOpen() && !ws_.stopped()) refresh();
    });
    live_.start();
    rebuild();
}

void WatchesTool::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    refresh();
}

bool WatchesTool::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == table_ && event->type() == QEvent::KeyPress && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Delete) {
        remove();
        return true;
    }
    return QWidget::eventFilter(watched, event);
}

void WatchesTool::rebuild()
{
    filling_ = true;
    const auto& list = ws_.watches();
    table_->setRowCount(static_cast<int>(list.size()));
    for (int row = 0; row < list.size(); ++row) {
        for (int c = 0; c < table_->columnCount(); ++c) {
            auto* it = new QTableWidgetItem;
            if (c != ExpressionColumn) it->setFlags(it->flags() & ~Qt::ItemIsEditable);
            table_->setItem(row, c, it);
        }
        table_->item(row, ExpressionColumn)->setText(list[row].expression);
    }
    filling_ = false;
    if (!ws_.isOpen()) {
        before_.clear();
        atStop_.clear();
    }
    refresh();
}

void WatchesTool::refresh()
{
    if (!isVisible() || table_->rowCount() != ws_.watches().size()) return;
    filling_ = true;
    WatchEvaluator evaluator(ws_);
    QHash<QString, QString> now;
    for (int row = 0; row < table_->rowCount(); ++row) {
        const Workspace::Watch& w = ws_.watches()[row];
        const WatchValue v = evaluator.evaluate(w.expression, w.type);
        QTableWidgetItem* value = table_->item(row, ValueColumn);
        value->setText(v.text);
        value->setToolTip(v.address ? v.text + QLatin1Char('\n') + tr("En %1 — double-clic : afficher en mémoire").arg(QString::fromStdString(hexAddress(*v.address))) : v.text);
        value->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(v.address.value_or(0)));
        const auto old = before_.constFind(key(w));
        const bool changed = v.ok && old != before_.cend() && *old != v.text;
        value->setForeground(!v.ok ? Colors::Dim : changed ? Colors::Changed : theme::surfaces().Text);
        if (v.ok) now.insert(key(w), v.text);
        QTableWidgetItem* type = table_->item(row, TypeColumn);
        type->setText(w.type >= 0 ? typeLabel(w.type) : v.type);
        type->setToolTip(v.type);
        type->setForeground(Colors::Dim);
    }
    if (ws_.stopped()) atStop_ = std::move(now);
    filling_ = false;
}

void WatchesTool::remove()
{
    auto list = ws_.watches();
    QList<int> rows;
    for (const QModelIndex& i : table_->selectionModel()->selectedRows()) rows << i.row();
    std::sort(rows.begin(), rows.end(), std::greater<>());
    for (const int row : std::as_const(rows)) list.removeAt(row);
    ws_.setWatches(list);
}

void WatchesTool::showMenu(const QPoint& pos)
{
    const QTableWidgetItem* it = table_->itemAt(pos);
    if (!it) return;
    const int row = it->row();
    const uint64_t address = table_->item(row, ValueColumn)->data(Qt::UserRole).toULongLong();
    const int current = ws_.watches()[row].type;
    QMenu m(this);
    if (address) {
        m.addAction(theme::icon("hex"), tr("Afficher en mémoire"), this, [this, address] { emit ws_.dataRequested(address); });
        m.addAction(tr("Qu'est-ce qui écrit ici ?"), this, [this, address, current] {
            const size_t size = current >= 0 ? fixedSize(static_cast<ValueType>(current)) : 0;
            emit ws_.watchRequested(address, size ? static_cast<int>(size) : 4, WatchKind::Write);
        });
    }
    QMenu* types = m.addMenu(tr("Lire comme"));
    auto choice = [&](int type) {
        QAction* a = types->addAction(typeLabel(type), this, [this, row, type] {
            auto list = ws_.watches();
            if (row < list.size()) list[row].type = type;
            ws_.setWatches(list);
        });
        a->setCheckable(true);
        a->setChecked(type == current);
    };
    choice(-1);
    for (const ValueType t : allValueTypes()) choice(static_cast<int>(t));
    m.addAction(tr("Modifier l'expression"), this, [this, row] { table_->editItem(table_->item(row, ExpressionColumn)); });
    m.addAction(theme::icon("copy"), tr("Copier la valeur"), this, [text = table_->item(row, ValueColumn)->text()] { QApplication::clipboard()->setText(text); });
    m.addSeparator();
    m.addAction(theme::icon("trash"), tr("Retirer"), this, &WatchesTool::remove);
    m.exec(table_->viewport()->mapToGlobal(pos));
}
