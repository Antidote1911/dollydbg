// Repris de CheatMagic (licence MIT).
#include "watchdialog.h"

#include "patchdialog.h"
#include "process.hpp"
#include "style.h"
#include "types.hpp"

#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

using namespace cm;

WatchDialog::WatchDialog(Process& proc, uint64_t address, int size, WatchKind kind, QWidget* parent)
    : QDialog(parent), proc_(proc), kind_(kind)
{
    setAttribute(Qt::WA_DeleteOnClose);
    const QString what = kind == WatchKind::Write    ? tr("Qu'est-ce qui écrit à")
                         : kind == WatchKind::Access ? tr("Qu'est-ce qui accède à")
                                                     : tr("Exécutions de l'instruction en");
    setWindowTitle(QStringLiteral("%1 %2").arg(what, QString::fromStdString(proc.describeAddress(address))));
    resize(760, 520);
    auto* lay = new QVBoxLayout(this);
    status_ = new QLabel;
    lay->addWidget(status_);
    auto* split = new QSplitter(Qt::Vertical);
    table_ = new QTableWidget(0, 3);
    table_->setHorizontalHeaderLabels({tr("Nombre"), tr("Adresse"), tr("Instruction")});
    table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->verticalHeader()->hide();
    table_->setFont(monospaceFont());
    split->addWidget(table_);
    regs_ = new QPlainTextEdit;
    regs_->setReadOnly(true);
    regs_->setFont(monospaceFont());
    regs_->setPlaceholderText(tr("Sélectionnez une instruction pour voir les registres."));
    split->addWidget(regs_);
    split->setSizes({300, 200});
    lay->addWidget(split, 1);
    auto* buttons = new QHBoxLayout;
    stopBtn_ = new QPushButton(tr("Arrêter"));
    auto* disBtn = new QPushButton(tr("Voir dans le désassembleur"));
    auto* nopBtn = new QPushButton(tr("Créer un script…"));
    nopBtn->setToolTip(tr("Ouvre la modification de l'instruction : NOP ou nouveau code, puis script pour la table."));
    buttons->addWidget(stopBtn_);
    buttons->addStretch();
    buttons->addWidget(disBtn);
    if (kind != WatchKind::Execute) buttons->addWidget(nopBtn);
    else nopBtn->hide();
    lay->addLayout(buttons);

    std::string err;
    if (!watcher_.start(proc.pid(), address, size, kind, &err)) {
        status_->setText(tr("Impossible de démarrer : %1").arg(QString::fromStdString(err)));
        stopBtn_->setEnabled(false);
    } else {
        status_->setText(tr("Surveillance en cours (point d'arrêt matériel)… Jouez pour déclencher l'accès."));
    }
    connect(stopBtn_, &QPushButton::clicked, this, [this] {
        watcher_.stop();
        stopBtn_->setEnabled(false);
        status_->setText(tr("Arrêté. %1 instruction(s) trouvée(s).").arg(hits_.size()));
    });
    connect(table_, &QTableWidget::currentCellChanged, this, [this](int row) {
        if (row < 0 || row >= static_cast<int>(hits_.size())) return;
        const auto& h = hits_[static_cast<size_t>(row)];
        QString txt = tr("Thread %1, dernier passage :\n\n").arg(h.threadId);
        txt += QString::fromStdString(h.regs.toString(proc_.is64Bit()));
        regs_->setPlainText(txt);
    });
    auto showDis = [this] {
        int row = table_->currentRow();
        if (row >= 0 && row < static_cast<int>(hits_.size()))
            emit showDisassembly(instructionAddress(hits_[static_cast<size_t>(row)]));
    };
    connect(disBtn, &QPushButton::clicked, this, showDis);
    connect(table_, &QTableWidget::cellDoubleClicked, this, showDis);
    connect(nopBtn, &QPushButton::clicked, this, &WatchDialog::createScript);
    auto* t = new QTimer(this);
    connect(t, &QTimer::timeout, this, &WatchDialog::refresh);
    t->start(250);
}

WatchDialog::~WatchDialog() { watcher_.stop(); }

uint64_t WatchDialog::instructionAddress(const WatchHit& h)
{
    if (kind_ == WatchKind::Execute) return h.ip;
    auto it = cache_.find(h.ip);
    if (it == cache_.end()) it = cache_.emplace(h.ip, previousInstruction(proc_, h.ip)).first;
    return it->second ? it->second->address : h.ip;
}

void WatchDialog::refresh()
{
    if (!watcher_.running() && stopBtn_->isEnabled()) {
        stopBtn_->setEnabled(false);
        QString e = QString::fromStdString(watcher_.error());
        status_->setText(e.isEmpty() ? tr("Le processus s'est terminé ou s'est détaché.") : e);
    }
    auto hits = watcher_.hits();
    if (hits.empty() && hits_.empty()) return;
    int cur = table_->currentRow();
    hits_ = std::move(hits);
    if (kind_ == WatchKind::Execute)
        for (auto& h : hits_) emit registersSeen(h.ip, h.regs);
    table_->setRowCount(static_cast<int>(hits_.size()));
    for (int r = 0; r < static_cast<int>(hits_.size()); ++r) {
        const auto& h = hits_[static_cast<size_t>(r)];
        uint64_t ia = instructionAddress(h);
        auto ins = disassembleOne(proc_, ia);
        auto set = [&](int c, const QString& s) {
            auto* item = table_->item(r, c);
            if (!item) table_->setItem(r, c, item = new QTableWidgetItem);
            if (item->text() != s) item->setText(s);
        };
        set(0, QString::number(h.count));
        set(1, QString::fromStdString(proc_.describeAddress(ia)));
        set(2, ins ? QString::fromStdString(toHex(ins->bytes.data(), ins->bytes.size()) + "   " + ins->text()) : "?");
    }
    if (cur < 0 && !hits_.empty()) table_->selectRow(0);
}

void WatchDialog::createScript()
{
    int row = table_->currentRow();
    if (row < 0 || row >= static_cast<int>(hits_.size())) return;
    PatchDialog dlg(proc_, instructionAddress(hits_[static_cast<size_t>(row)]), false, {}, this);
    if (!dlg.valid() || dlg.exec() != QDialog::Accepted || dlg.choice() != PatchDialog::Choice::Script) return;
    emit addScript(dlg.scriptDescription(), dlg.script());
    status_->setText(tr("Script ajouté à la table : cochez-le pour l'activer."));
}
