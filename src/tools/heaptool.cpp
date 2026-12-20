#include "processtools.h"
#include "heap.hpp"
#include "theme.h"
#include "workspace.h"

#include <QAbstractTableModel>
#include <QComboBox>
#include <QFutureWatcher>
#include <QHeaderView>
#include <QLabel>
#include <QShowEvent>
#include <QTableView>
#include <QToolButton>
#include <QVBoxLayout>
#include <QtConcurrentRun>

#include <algorithm>

namespace {
using cm::HeapBlock;
using cm::HeapSnapshot;
using cm::HeapState;

class HeapModel final : public QAbstractTableModel {
public:
    using QAbstractTableModel::QAbstractTableModel;
    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : int(rows_.size()); }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 3; }
    QVariant headerData(int col, Qt::Orientation orientation, int role) const override
    {
        if (role != Qt::DisplayRole || orientation != Qt::Horizontal) return {};
        return QStringList{tr("Adresse"), tr("Octets"), tr("État")}.value(col);
    }
    const HeapBlock& block(int row) const { return blocks_.at(rows_.at(row)); }
    QVariant data(const QModelIndex& i, int role) const override
    {
        if (!i.isValid() || i.row() >= rowCount()) return {};
        const auto& b = block(i.row());
        if (role == Qt::ForegroundRole && i.column() == 2 && b.state == HeapState::Free) return theme::Good;
        if (role == Qt::UserRole) return QVariant::fromValue<qulonglong>(b.address);
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole) return {};
        if (i.column() == 0) return QString::fromStdString(cm::hexAddress(b.address));
        if (i.column() == 1) return QString::number(b.size);
        switch (b.state) {
        case HeapState::Allocated: return tr("Alloué");
        case HeapState::InUseOrCached: return tr("Occupé ou en cache");
        case HeapState::Free: return tr("Libre");
        case HeapState::Unknown: return tr("Indéterminé");
        }
        return {};
    }
    void replace(std::vector<HeapBlock> blocks)
    {
        beginResetModel();
        blocks_ = std::move(blocks);
        rebuild();
        endResetModel();
    }
    void filter(int mode)
    {
        beginResetModel();
        filter_ = mode;
        rebuild();
        endResetModel();
    }
    void sort(int col, Qt::SortOrder order) override
    {
        beginResetModel();
        column_ = col;
        order_ = order;
        rebuild();
        endResetModel();
    }
private:
    void rebuild()
    {
        rows_.clear();
        for (size_t i = 0; i < blocks_.size(); ++i) {
            const auto state = blocks_[i].state;
            if (filter_ == 1 && state != HeapState::Allocated && state != HeapState::InUseOrCached) continue;
            if (filter_ == 2 && state != HeapState::Free) continue;
            rows_.push_back(i);
        }
        auto key = [this](const HeapBlock& b) {
            return column_ == 0 ? b.address : column_ == 1 ? b.size : uint64_t(b.state);
        };
        std::sort(rows_.begin(), rows_.end(), [&](size_t i, size_t j) {
            const auto a = key(blocks_[i]), b = key(blocks_[j]);
            if (a == b) return blocks_[i].address < blocks_[j].address;
            return order_ == Qt::AscendingOrder ? a < b : a > b;
        });
    }
    std::vector<HeapBlock> blocks_;
    std::vector<size_t> rows_;
    int column_ = 0, filter_ = 0;
    Qt::SortOrder order_ = Qt::AscendingOrder;
};

class HeapTool final : public QWidget {
public:
    explicit HeapTool(Workspace& ws) : ws_(ws)
    {
        auto* layout = new QVBoxLayout(this);
        layout->setContentsMargins(4, 4, 4, 4);
        auto* bar = new QHBoxLayout;
        auto* filter = new QComboBox;
        filter->setAccessibleName(tr("État des blocs du tas"));
        filter->addItems({tr("Tous les blocs"), tr("Occupés"), tr("Libres")});
        auto* refresh = theme::iconButton("refresh", tr("Rafraîchir le tas"));
        bar->addWidget(filter, 1);
        bar->addWidget(refresh);
        layout->addLayout(bar);
        status_ = new QLabel;
        status_->setWordWrap(true);
        layout->addWidget(status_);
        auto* table = new QTableView;
        table->setAccessibleName(tr("Blocs du tas"));
        model_ = new HeapModel(table);
        table->setModel(model_);
        table->setAlternatingRowColors(true);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setFont(theme::monospaceFont());
        table->verticalHeader()->hide();
        table->verticalHeader()->setDefaultSectionSize(table->fontMetrics().height() + 6);
        table->setColumnWidth(0, table->fontMetrics().horizontalAdvance("000000000000") + 30);
        table->setColumnWidth(1, table->fontMetrics().horizontalAdvance("00000000") + 22);
        table->horizontalHeader()->setStretchLastSection(true);
        table->sortByColumn(0, Qt::AscendingOrder);
        table->setSortingEnabled(true);
        layout->addWidget(table, 1);
        connect(table, &QTableView::activated, this, [this](const QModelIndex& i) {
            if (i.isValid() && i.row() < model_->rowCount()) emit ws_.dataRequested(model_->block(i.row()).address);
        });
        connect(refresh, &QToolButton::clicked, this, &HeapTool::load);
        connect(filter, &QComboBox::currentIndexChanged, model_, &HeapModel::filter);
        connect(&ws_, &Workspace::processChanged, this, [this] {
            cancel();
            model_->replace({});
            if (isVisible()) load();
        });
        connect(&ws_, &Workspace::stopStateChanged, this, [this](bool newStop) {
            if (newStop && isVisible() && ws_.stopped()) load();
        });
        connect(&ws_, &Workspace::debugStateChanged, this, [this] {
            if (isVisible() && ws_.attached() && !ws_.stopped()) load();
        });
    }
    ~HeapTool() override { cancel(); }
protected:
    void showEvent(QShowEvent* e) override
    {
        QWidget::showEvent(e);
        load();
    }
private:
    void cancel()
    {
        if (cancel_) *cancel_ = true;
        cancel_.reset();
    }
    void load()
    {
        cancel();
        model_->replace({});
        if (!ws_.isOpen()) return status_->setText(tr("Aucun processus ouvert"));
        if (ws_.attached() && !ws_.stopped()) return status_->setText(tr("Mettez le programme en pause pour lire le tas."));
        status_->setText(tr("Lecture du tas…"));
        auto* watcher = new QFutureWatcher<HeapSnapshot>(this);
        cancel_ = std::make_shared<std::atomic<bool>>(false);
        connect(watcher, &QFutureWatcher<HeapSnapshot>::finished, this, [this, watcher, flag = cancel_] {
            watcher->deleteLater();
            if (*flag) return; // autre arrêt ou autre programme
            auto snapshot = watcher->future().takeResult();
            if (snapshot.status == HeapSnapshot::Unsupported) return status_->setText(tr("Aucun tas compatible trouvé dans ce processus."));
            if (snapshot.status == HeapSnapshot::Unreadable) return status_->setText(tr("Lecture du tas impossible."));
            const auto freeCount = std::count_if(snapshot.blocks.begin(), snapshot.blocks.end(), [](const auto& b) { return b.state == HeapState::Free; });
            QString text = freeCount == 1 ? tr("1 bloc libre sur %1.").arg(snapshot.blocks.size())
                                          : tr("%1 blocs libres sur %2.").arg(freeCount).arg(snapshot.blocks.size());
            if (snapshot.status == HeapSnapshot::Incomplete) text += tr(" Relevé incomplet.");
            if (snapshot.status == HeapSnapshot::Limit) text += tr(" Limite de 200 000 blocs atteinte.");
#ifdef __linux__
            text += tr(" Tas principal glibc, tailles avec en-tête. Les caches peuvent contenir des blocs libérés.");
#endif
            if (!ws_.stopped()) text += tr(" Relevé à chaud.");
            status_->setText(text);
            model_->replace(std::move(snapshot.blocks));
        });
        watcher->setFuture(QtConcurrent::run([pid = ws_.process().pid(), flag = cancel_] { return cm::readHeap(pid, *flag); }));
    }

    Workspace& ws_;
    HeapModel* model_;
    QLabel* status_;
    std::shared_ptr<std::atomic<bool>> cancel_;
};
} // namespace

QWidget* createHeapTool(Workspace& ws) { return new HeapTool(ws); }
