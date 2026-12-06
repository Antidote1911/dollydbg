// Repris de CheatMagic (licence MIT).
#include "pointerscandialog.h"

#include "expression.hpp"
#include "process.hpp"
#include "style.h"
#include "types.hpp"

#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QProgressBar>
#include <QPushButton>
#include <QSpinBox>
#include <QTableView>
#include <QTextStream>
#include <QTimer>
#include <QVBoxLayout>
#include <QtConcurrent>

using namespace cm;

static QString offText(int64_t o)
{
    return o < 0 ? "-" + QString::number(-o, 16).toUpper() : QString::number(o, 16).toUpper();
}

QVariant PointerPathModel::headerData(int section, Qt::Orientation o, int role) const
{
    if (o != Qt::Horizontal || role != Qt::DisplayRole) return {};
    if (section == 0) return tr("Base");
    if (section == maxOffsets_ + 1) return tr("Pointe vers");
    return tr("Décalage %1").arg(section);
}

QVariant PointerPathModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid()) return {};
    const auto& p = paths_[static_cast<size_t>(index.row())];
    if (role == Qt::FontRole) return monospaceFont();
    if (role == Qt::ForegroundRole && index.column() == 0) return Colors::Static;
    if (role != Qt::DisplayRole) return {};
    if (index.column() == 0) return QString::fromStdString(p.module) + "+" + QString::number(p.moduleOffset, 16).toUpper();
    if (index.column() == maxOffsets_ + 1) {
        auto a = PointerScanner::resolve(proc_, p);
        return a ? QString::fromStdString(hexAddress(*a)) : QStringLiteral("??");
    }
    int i = index.column() - 1;
    if (i < static_cast<int>(p.offsets.size())) return offText(p.offsets[static_cast<size_t>(i)]);
    return {};
}

void PointerPathModel::setPaths(std::vector<PointerPath> paths)
{
    beginResetModel();
    paths_ = std::move(paths);
    maxOffsets_ = 1;
    for (auto& p : paths_) maxOffsets_ = std::max(maxOffsets_, static_cast<int>(p.offsets.size()));
    endResetModel();
}

PointerScanDialog::PointerScanDialog(Process& proc, QWidget* parent) : QDialog(parent), proc_(proc)
{
    setWindowTitle(tr("Scan de pointeurs — Dollydebug"));
    resize(900, 640);
    auto* lay = new QVBoxLayout(this);
    auto* form = new QFormLayout;
    target_ = new QLineEdit;
    target_->setPlaceholderText(tr("Adresse dont on cherche un chemin stable"));
    maxLevel_ = new QSpinBox;
    maxLevel_->setRange(1, 10);
    maxLevel_->setValue(5);
    maxOffset_ = new QLineEdit("1000");
    maxResults_ = new QSpinBox;
    maxResults_->setRange(100, 10000000);
    maxResults_->setValue(200000);
    maxResults_->setSingleStep(10000);
    modules_ = new QLineEdit;
    modules_->setPlaceholderText(tr("Tous les modules (ou ex : game.exe, engine.dll)"));
    form->addRow(tr("Adresse cible :"), target_);
    form->addRow(tr("Niveau max :"), maxLevel_);
    form->addRow(tr("Décalage max (hexa) :"), maxOffset_);
    form->addRow(tr("Résultats max :"), maxResults_);
    form->addRow(tr("Modules de base :"), modules_);
    lay->addLayout(form);
    auto* row = new QHBoxLayout;
    scanBtn_ = new QPushButton(tr("Lancer le scan"));
    scanBtn_->setObjectName("primary");
    auto* cancelBtn = new QPushButton(tr("Annuler"));
    progress_ = new QProgressBar;
    progress_->setRange(0, 1000);
    row->addWidget(scanBtn_);
    row->addWidget(cancelBtn);
    row->addWidget(progress_, 1);
    lay->addLayout(row);
    status_ = new QLabel(tr("Astuce : après un redémarrage du jeu, retrouvez la nouvelle adresse puis utilisez « Filtrer » "
                            "pour ne garder que les chemins encore valides."));
    status_->setWordWrap(true);
    lay->addWidget(status_);
    model_ = new PointerPathModel(proc_, this);
    view_ = new QTableView;
    view_->setModel(model_);
    view_->setSelectionBehavior(QAbstractItemView::SelectRows);
    view_->verticalHeader()->setDefaultSectionSize(20);
    view_->horizontalHeader()->setStretchLastSection(true);
    lay->addWidget(view_, 1);
    auto* bottom = new QHBoxLayout;
    auto* filterBtn = new QPushButton(tr("Filtrer : pointe vers…"));
    auto* addBtn = new QPushButton(tr("Ajouter à la table"));
    auto* saveBtn = new QPushButton(tr("Enregistrer…"));
    auto* loadBtn = new QPushButton(tr("Charger…"));
    bottom->addWidget(filterBtn);
    bottom->addStretch();
    bottom->addWidget(loadBtn);
    bottom->addWidget(saveBtn);
    bottom->addWidget(addBtn);
    lay->addLayout(bottom);

    auto* timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, [this] {
        progress_->setValue(static_cast<int>(scanner_.progress * 1000));
        status_->setText(tr("Carte : %1 pointeurs · chemins trouvés : %2")
                             .arg(scanner_.mapSize.load())
                             .arg(scanner_.found.load()));
    });
    connect(scanBtn_, &QPushButton::clicked, this, [this, timer] {
        startScan();
        if (watcher_.isRunning()) timer->start(200);
    });
    connect(cancelBtn, &QPushButton::clicked, this, [this] { scanner_.cancel = true; });
    connect(&watcher_, &QFutureWatcher<std::vector<PointerPath>>::finished, this, [this, timer] {
        timer->stop();
        scanBtn_->setEnabled(true);
        progress_->setValue(1000);
        auto res = watcher_.result();
        status_->setText(error_.empty() ? tr("%1 chemins trouvés (les plus courts en premier).").arg(res.size())
                                        : QString::fromStdString(error_));
        model_->setPaths(std::move(res));
    });
    connect(filterBtn, &QPushButton::clicked, this, &PointerScanDialog::filterPaths);
    connect(saveBtn, &QPushButton::clicked, this, &PointerScanDialog::savePaths);
    connect(loadBtn, &QPushButton::clicked, this, &PointerScanDialog::loadPaths);
    auto add = [this] {
        for (auto& idx : view_->selectionModel()->selectedRows()) {
            const auto& p = model_->paths()[static_cast<size_t>(idx.row())];
            emit addToTable(tr("Pointeur %1").arg(QString::fromStdString(p.toString())),
                            QString::fromStdString(p.toExpression()));
        }
    };
    connect(addBtn, &QPushButton::clicked, this, add);
    connect(view_, &QTableView::doubleClicked, this, add);
}

void PointerScanDialog::setTarget(uint64_t address) { target_->setText(QString::fromStdString(hexAddress(address))); }

void PointerScanDialog::startScan()
{
    std::string err;
    auto t = evaluateAddress(&proc_, target_->text().toStdString(), &err);
    auto off = parseInt(maxOffset_->text().toStdString(), true);
    if (!t || !off || *off <= 0) {
        QMessageBox::warning(this, tr("Scan de pointeurs"), t ? tr("Décalage max invalide") : QString::fromStdString(err));
        return;
    }
    PointerScanParams p;
    p.target = *t;
    p.maxLevel = maxLevel_->value();
    p.maxOffset = *off;
    p.maxResults = static_cast<size_t>(maxResults_->value());
    for (auto& m : modules_->text().split(',', Qt::SkipEmptyParts)) p.baseModules.push_back(m.trimmed().toStdString());
    scanBtn_->setEnabled(false);
    error_.clear();
    watcher_.setFuture(QtConcurrent::run([this, p] { return scanner_.scan(proc_, p, &error_); }));
}

void PointerScanDialog::filterPaths()
{
    bool ok = false;
    QString text = QInputDialog::getText(this, tr("Filtrer"), tr("Nouvelle adresse de la valeur :"), QLineEdit::Normal,
                                         target_->text(), &ok);
    if (!ok) return;
    std::string err;
    auto a = evaluateAddress(&proc_, text.toStdString(), &err);
    if (!a) {
        QMessageBox::warning(this, tr("Filtrer"), QString::fromStdString(err));
        return;
    }
    size_t before = model_->paths().size();
    auto kept = PointerScanner::filter(proc_, model_->paths(), *a);
    status_->setText(tr("%1 chemins conservés sur %2.").arg(kept.size()).arg(before));
    model_->setPaths(std::move(kept));
    target_->setText(text);
}

void PointerScanDialog::savePaths()
{
    QString path = QFileDialog::getSaveFileName(this, tr("Enregistrer les pointeurs"), {}, tr("Liste de pointeurs (*.ptr)"));
    if (path.isEmpty()) return;
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Text)) return;
    QTextStream s(&f);
    for (auto& p : model_->paths()) s << QString::fromStdString(p.toString()) << "\n";
}

void PointerScanDialog::loadPaths()
{
    QString path = QFileDialog::getOpenFileName(this, tr("Charger des pointeurs"), {}, tr("Liste de pointeurs (*.ptr)"));
    if (path.isEmpty()) return;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) return;
    std::vector<PointerPath> paths;
    QTextStream s(&f);
    while (!s.atEnd())
        if (auto p = PointerPath::fromString(s.readLine().toStdString())) paths.push_back(*p);
    model_->setPaths(std::move(paths));
}
