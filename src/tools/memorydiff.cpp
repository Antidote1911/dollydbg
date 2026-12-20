// Deux relevés explicites d'une même plage, indépendants du surlignage au dernier arrêt dans l'hexa.
#include "processtools.h"
#include "hextools.h"
#include "theme.h"
#include "workspace.h"

#include <QAbstractTableModel>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTableView>
#include <QToolButton>
#include <QVBoxLayout>

namespace {
constexpr int maxBytes = 16 * 1024 * 1024;

class Changes : public QAbstractTableModel {
public:
    using QAbstractTableModel::QAbstractTableModel;
    struct Run { int offset, length; };
    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : int(runs_.size()); }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 4; }
    QVariant headerData(int col, Qt::Orientation orientation, int role) const override
    {
        if (role != Qt::DisplayRole || orientation != Qt::Horizontal) return {};
        return QStringList{tr("Adresse"), tr("Octets"), tr("Avant"), tr("Après")}.value(col);
    }
    QVariant data(const QModelIndex& i, int role) const override
    {
        if (!i.isValid() || i.row() >= rowCount()) return {};
        if (role == Qt::ForegroundRole && i.column() == 3) return theme::code::Changed;
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole) return {};
        const auto [offset, count] = runs_[i.row()];
        if (!i.column()) return QString::fromStdString(cm::hexAddress(base_ + offset));
        if (i.column() == 1) return count;
        return QString::fromLatin1((i.column() == 2 ? a_ : b_).mid(offset, count).toHex(' ').toUpper());
    }
    void begin(uint64_t base, QByteArray bytes)
    {
        beginResetModel();
        base_ = base;
        a_ = std::move(bytes);
        b_.clear();
        std::vector<Run>().swap(runs_);
        endResetModel();
    }
    int compare(QByteArray bytes)
    {
        beginResetModel();
        b_ = std::move(bytes);
        runs_.clear();
        int changed = 0;
        for (int i = 0; i < a_.size();) {
            if (a_.at(i) == b_.at(i)) { ++i; continue; }
            const int start = i++;
            while (i < a_.size() && i - start < 16 && a_.at(i) != b_.at(i)) ++i;
            runs_.push_back({start, i - start});
            changed += i - start;
        }
        endResetModel();
        return changed;
    }
    uint64_t base() const { return base_; }
    const QByteArray& after() const { return b_; }
    Run run(int row) const { return runs_.at(row); }

private:
    uint64_t base_ = 0;
    QByteArray a_, b_;
    std::vector<Run> runs_;
};

class MemoryDiff : public QWidget {
public:
    explicit MemoryDiff(Workspace& ws) : ws_(ws)
    {
        auto* layout = new QVBoxLayout(this);
        layout->setContentsMargins(4, 4, 4, 4);
        auto* range = new QHBoxLayout;
        address_ = new QLineEdit;
        address_->setObjectName("snapshotAddress");
        address_->setPlaceholderText(tr("Adresse ou expression"));
        address_->setAccessibleName(address_->placeholderText());
        size_ = new QSpinBox;
        size_->setAccessibleName(tr("Nombre d'octets"));
        size_->setRange(1, maxBytes);
        size_->setValue(256);
        size_->setSuffix(tr(" octets"));
        connect(size_, &QSpinBox::valueChanged, this, [this](int n) { size_->setSuffix(n == 1 ? tr(" octet") : tr(" octets")); });
        size_->setToolTip(tr("Taille en décimal, jusqu'à 16 Mio"));
        selection_ = theme::iconButton("hex", tr("Reprendre la sélection de l'hexa mémoire"));
        selection_->setObjectName("snapshotSelection");
        range->addWidget(address_, 1);
        range->addWidget(size_);
        range->addWidget(selection_);
        layout->addLayout(range);
        auto* buttons = new QHBoxLayout;
        before_ = new QPushButton(tr("Capturer A"));
        before_->setObjectName("snapshotBefore");
        after_ = new QPushButton(tr("Comparer à A"));
        after_->setObjectName("snapshotAfter");
        promote_ = new QPushButton(tr("B devient A"));
        promote_->setToolTip(tr("Prendre le dernier relevé comme nouvelle référence"));
        promote_->setObjectName("snapshotPromote");
        reset_ = theme::iconButton("trash", tr("Effacer les deux relevés"));
        reset_->setObjectName("snapshotReset");
        buttons->addWidget(before_);
        buttons->addWidget(after_);
        buttons->addWidget(promote_);
        buttons->addWidget(reset_);
        buttons->addStretch();
        layout->addLayout(buttons);
        status_ = new QLabel;
        status_->setWordWrap(true);
        status_->setTextFormat(Qt::PlainText);
        layout->addWidget(status_);
        auto* table = new QTableView;
        table->setAccessibleName(tr("Différences en mémoire"));
        table->setFont(theme::monospaceFont());
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setAlternatingRowColors(true);
        model_ = new Changes(table);
        table->setModel(model_);
        table->verticalHeader()->hide();
        table->verticalHeader()->setDefaultSectionSize(table->fontMetrics().height() + 6);
        table->setColumnWidth(0, table->fontMetrics().horizontalAdvance("0000000000000000") + 16);
        table->setColumnWidth(1, table->fontMetrics().horizontalAdvance(tr("Octets")) + 16);
        for (int col : {2, 3}) table->horizontalHeader()->setSectionResizeMode(col, QHeaderView::Stretch);
        layout->addWidget(table, 1);
        connect(table, &QTableView::activated, this, [this](const QModelIndex& i) {
            if (!i.isValid() || i.row() >= model_->rowCount()) return;
            const auto [offset, count] = model_->run(i.row());
            const uint64_t a = model_->base() + offset;
            emit ws_.dataRequested(a);
            if (auto* editor = memoryEditor()) editor->selectRange(a, a + count);
        });
        connect(selection_, &QToolButton::clicked, this, [this] {
            auto* editor = memoryEditor();
            if (!editor) return;
            const uint64_t length = editor->selectionEnd() - editor->selectionBegin();
            if (length > maxBytes) {
                status_->setText(tr("Sélection trop grande. Choisissez au plus 16 Mio."));
                return;
            }
            address_->setText(QStringLiteral("0x%1").arg(editor->selectionBegin(), 0, 16));
            if (editor->hasSelection()) size_->setValue(int(length));
        });
        connect(before_, &QPushButton::clicked, this, [this] { capture(false); });
        connect(after_, &QPushButton::clicked, this, [this] { capture(true); });
        connect(promote_, &QPushButton::clicked, this, [this] { start(model_->base(), model_->after()); });
        connect(reset_, &QToolButton::clicked, this, &MemoryDiff::reset);
        connect(&ws_, &Workspace::processChanged, this, [this] { address_->clear(); reset(); });
        reset();
    }

private:
    HexEditor* memoryEditor() const
    {
        auto* hub = HexHub::of(ws_);
        return hub->editorFor(hub->memory());
    }
    void reset()
    {
        model_->begin(0, {});
        enableRange(true);
        status_->setText(ws_.isOpen() ? tr("Sélectionnez une plage puis capturez l'état initial.") : tr("Aucun processus ouvert"));
    }
    void enableRange(bool on)
    {
        QWidget* inputs[] = {address_, size_, selection_, before_};
        for (auto* input : inputs) input->setEnabled(on && ws_.isOpen());
        after_->setEnabled(!on);
        reset_->setEnabled(!on);
        promote_->setEnabled(false);
    }
    void start(uint64_t at, QByteArray bytes)
    {
        model_->begin(at, std::move(bytes));
        enableRange(false);
        status_->setText(tr("A en %1. Effectuez une action puis comparez.").arg(QString::fromStdString(cm::hexAddress(at))));
    }
    void capture(bool compare)
    {
        if (!ws_.isOpen()) return;
        // Une expression indirecte peut changer de cible entre A et B. Toujours relire l'adresse de A.
        auto at = compare ? std::optional<uint64_t>(model_->base()) : ws_.resolve(address_->text().trimmed());
        const int length = size_->value();
        if (!at || *at > UINT64_MAX - uint64_t(length)) {
            status_->setText(tr("Adresse ou plage invalide."));
            return;
        }
        QByteArray bytes(length, Qt::Uninitialized);
        const size_t read = ws_.process().read(*at, bytes.data(), length);
        if (read != size_t(length)) {
            status_->setText(tr("Relevé ignoré. Octets lisibles %1 / %2.").arg(read).arg(length));
            return;
        }
        if (!compare) return start(*at, std::move(bytes));
        const int changed = model_->compare(std::move(bytes));
        promote_->setEnabled(true);
        if (!changed) status_->setText(tr("Les deux relevés sont identiques."));
        else if (changed == 1) status_->setText(tr("1 octet modifié sur %1. Double-cliquez pour le voir dans l'hexa.").arg(length));
        else status_->setText(tr("%1 octets modifiés sur %2. Double-cliquez pour les voir dans l'hexa.").arg(changed).arg(length));
    }

    Workspace& ws_;
    QLineEdit* address_;
    QSpinBox* size_;
    QToolButton *selection_, *reset_;
    QPushButton *before_, *after_, *promote_;
    QLabel* status_;
    Changes* model_;
};
} // namespace

QWidget* createMemoryDiffTool(Workspace& ws) { return new MemoryDiff(ws); }
