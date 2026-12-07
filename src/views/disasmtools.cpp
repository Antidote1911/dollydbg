// Repris de CheatMagic (licence MIT).
#include "disasmtools.h"

#include "process.hpp"
#include "style.h"
#include "symbols.hpp"

#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QSplitter>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QtConcurrent>

#include <cstring>

using namespace cm;

namespace {
bool floatOperand(const Instruction& ins, bool* isDouble)
{
    const std::string& m = ins.mnemonic;
    if (m.rfind("cvtsi2", 0) == 0) return false; // source entière
    if (m.find("ss") != std::string::npos || m.find("ps") != std::string::npos) {
        *isDouble = false;
        return true;
    }
    if (m.find("sd") != std::string::npos || m.find("pd") != std::string::npos) {
        *isDouble = true;
        return true;
    }
    return false;
}
} // namespace

cm::ValueType memoryValueType(const Instruction& ins)
{
    bool dbl = false;
    if (floatOperand(ins, &dbl)) return dbl ? ValueType::Double : ValueType::Float;
    switch (ins.mem.size) {
    case 1: return ValueType::Byte;
    case 2: return ValueType::Int16;
    case 8: return ValueType::Int64;
    default: return ValueType::Int32;
    }
}

QString memoryValueText(const Process& proc, SymbolTable* symbols, uint64_t address, const Instruction& ins)
{
    uint8_t buf[64] = {};
    bool dbl = false;
    const bool flt = floatOperand(ins, &dbl);
    const int size = ins.mem.size;
    if (size == 0 || size > 8) {
        // lea ou accès large : ce qui se trouve à l'adresse, si c'est reconnaissable.
        if (symbols)
            if (auto s = symbols->lookup(address); s && s->offset == 0) return QString::fromStdString(s->shortName);
        const size_t got = proc.read(address, buf, sizeof(buf) - 1);
        size_t n = 0;
        auto printable = [](uint8_t c) { return c >= 0x20 ? c != 0x7F : c == '\n' || c == '\t' || c == '\r'; };
        while (n < got && printable(buf[n])) ++n;
        if (n < 4 || (n < got && buf[n] != 0)) return {};
        QString text = QString::fromUtf8(reinterpret_cast<const char*>(buf), static_cast<qsizetype>(n));
        if (text.contains(QChar::ReplacementCharacter)) return {}; // pas du texte UTF-8
        text.replace('\n', QStringLiteral("\\n")).replace('\t', QStringLiteral("\\t")).replace('\r', QStringLiteral("\\r"));
        const bool cut = text.size() > 40 || n == got;
        return QStringLiteral("\"%1%2\"").arg(text.left(40), cut ? QStringLiteral("…") : QString());
    }
    if (!proc.readExact(address, buf, static_cast<size_t>(size))) return QStringLiteral("??");
    if (flt && size == 4 && !dbl) {
        float f;
        std::memcpy(&f, buf, 4);
        return QString::fromStdString(formatFloat(f));
    }
    if (flt && size == 8 && dbl) {
        double d;
        std::memcpy(&d, buf, 8);
        return QString::fromStdString(formatDouble(d));
    }
    uint64_t v = 0;
    std::memcpy(&v, buf, static_cast<size_t>(size));
    if (size == 8) {
        // Pointeur ? Nom de la fonction visée.
        if (symbols)
            if (auto s = symbols->lookup(v); s && s->offset == 0) return QString::fromStdString(s->shortName);
        return QStringLiteral("0x") + QString::number(v, 16).toUpper();
    }
    const int64_t sv = size == 1 ? static_cast<int8_t>(v) : size == 2 ? static_cast<int16_t>(v) : static_cast<int32_t>(v);
    QString t = QString::number(sv);
    if (v > 9) t += QStringLiteral(" (0x%1)").arg(QString::number(v, 16).toUpper());
    return t;
}

// ====================================================================== SweepResultsDialog

SweepResultsDialog::SweepResultsDialog(Process& proc, SymbolTable* symbols, const QString& title,
                                       const std::string& module, std::function<bool(const Instruction&)> match,
                                       QWidget* parent)
    : QDialog(parent), proc_(proc), symbols_(symbols)
{
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle(title);
    resize(820, 480);
    auto* lay = new QVBoxLayout(this);
    status_ = new QLabel(tr("Parcours du code de %1…").arg(QString::fromStdString(module)));
    lay->addWidget(status_);
    progress_ = new QProgressBar;
    progress_->setRange(0, 1000);
    lay->addWidget(progress_);
    table_ = new QTableWidget(0, 3);
    table_->setHorizontalHeaderLabels({tr("Adresse"), tr("Fonction"), tr("Instruction")});
    table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->verticalHeader()->hide();
    table_->setFont(monospaceFont());
    lay->addWidget(table_, 1);
    auto* buttons = new QHBoxLayout;
    stop_ = new QPushButton(tr("Arrêter"));
    auto* previous = new QPushButton(tr("◀ Précédent"));
    auto* next = new QPushButton(tr("Suivant ▶"));
    auto* go = new QPushButton(tr("Voir dans le désassembleur"));
    buttons->addWidget(stop_);
    buttons->addWidget(previous);
    buttons->addWidget(next);
    buttons->addStretch();
    buttons->addWidget(go);
    lay->addLayout(buttons);

    auto open = [this] {
        int row = table_->currentRow();
        uint64_t a = 0;
        {
            std::lock_guard lock(mtx_);
            if (row < 0 || row >= static_cast<int>(found_.size())) return;
            a = found_[static_cast<size_t>(row)].address;
        }
        emit gotoAddress(a);
    };
    connect(go, &QPushButton::clicked, this, open);
    connect(previous, &QPushButton::clicked, this, [this] { navigate(-1); });
    connect(next, &QPushButton::clicked, this, [this] { navigate(1); });
    connect(table_, &QTableWidget::cellDoubleClicked, this, open);
    connect(stop_, &QPushButton::clicked, this, [this] { cancel_ = true; });

    future_ = QtConcurrent::run([this, module, match = std::move(match)] {
        SweepOptions opt;
        opt.cancel = &cancel_;
        opt.progressData = this;
        opt.progress = [](double f, void* self) { static_cast<SweepResultsDialog*>(self)->fraction_ = f; };
        sweepCode(proc_, module, opt, [&](const Instruction& ins) {
            if (ins.mnemonic == "db" || !match(ins)) return true;
            std::lock_guard lock(mtx_);
            found_.push_back(ins);
            return found_.size() < kLimit;
        });
        done_ = true;
    });
    auto* t = new QTimer(this);
    connect(t, &QTimer::timeout, this, &SweepResultsDialog::poll);
    t->start(150);
}

void SweepResultsDialog::navigate(int delta)
{
    const int count = table_->rowCount();
    if (!count) return;
    int row = table_->currentRow();
    if (row < 0) row = delta > 0 ? 0 : count - 1;
    else row = (row + delta + count) % count;
    table_->selectRow(row);
    table_->scrollToItem(table_->item(row, 0), QAbstractItemView::PositionAtCenter);
    std::lock_guard lock(mtx_);
    if (row >= 0 && row < static_cast<int>(found_.size())) emit gotoAddress(found_[static_cast<size_t>(row)].address);
}

SweepResultsDialog::~SweepResultsDialog()
{
    cancel_ = true;
    future_.waitForFinished();
}

void SweepResultsDialog::poll()
{
    std::vector<Instruction> fresh;
    {
        std::lock_guard lock(mtx_);
        fresh.assign(found_.begin() + static_cast<ptrdiff_t>(shown_), found_.end());
        shown_ = found_.size();
    }
    for (auto& ins : fresh) {
        const int r = table_->rowCount();
        table_->insertRow(r);
        QString fn;
        if (symbols_)
            if (auto s = symbols_->lookup(ins.address))
                fn = QString::fromStdString(s->shortName) + (s->offset ? QStringLiteral("+%1").arg(s->offset, 0, 16).toUpper() : QString());
        table_->setItem(r, 0, new QTableWidgetItem(QString::fromStdString(proc_.describeAddress(ins.address))));
        table_->setItem(r, 1, new QTableWidgetItem(fn));
        table_->setItem(r, 2, new QTableWidgetItem(QString::fromStdString(ins.text())));
    }
    progress_->setValue(static_cast<int>(fraction_ * 1000));
    if (done_) {
        progress_->setValue(1000);
        stop_->setEnabled(false);
        const QString n = tr("%n résultat(s)", nullptr, static_cast<int>(shown_));
        status_->setText(cancel_ ? tr("Arrêté. %1").arg(n)
                                 : shown_ >= kLimit ? tr("%1 (limite atteinte)").arg(n) : tr("Terminé. %1").arg(n));
    }
}

// ====================================================================== AccessListDialog

AccessListDialog::AccessListDialog(Process& proc, const Instruction& ins, QWidget* parent)
    : QDialog(parent), proc_(proc), ins_(ins)
{
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle(tr("Adresses accédées par %1").arg(QString::fromStdString(proc.describeAddress(ins.address))));
    resize(760, 520);
    auto* lay = new QVBoxLayout(this);
    auto* what = new QLabel(QString::fromStdString(ins.text()));
    what->setFont(monospaceFont());
    lay->addWidget(what);
    status_ = new QLabel;
    status_->setWordWrap(true);
    lay->addWidget(status_);
    auto* split = new QSplitter(Qt::Vertical);
    table_ = new QTableWidget(0, 3);
    table_->setHorizontalHeaderLabels({tr("Adresse"), tr("Nombre"), tr("Valeur")});
    table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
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
    regs_->setPlaceholderText(tr("Sélectionnez une adresse pour voir les registres."));
    split->addWidget(regs_);
    split->setSizes({300, 180});
    lay->addWidget(split, 1);
    auto* buttons = new QHBoxLayout;
    stop_ = new QPushButton(tr("Arrêter"));
    auto* hex = new QPushButton(tr("Afficher dans l'éditeur hexa"));
    auto* add = new QPushButton(tr("Ajouter à la table"));
    buttons->addWidget(stop_);
    buttons->addStretch();
    buttons->addWidget(hex);
    buttons->addWidget(add);
    lay->addLayout(buttons);

    const bool is64 = proc.codeIs64(ins.address);
    watcher_.setAddressProbe([ins, is64](const CpuRegisters& r) { return effectiveAddress(ins, r, is64); });
    std::string err;
    if (!watcher_.start(proc.pid(), ins.address, 1, WatchKind::Execute, &err)) {
        status_->setText(tr("Impossible de démarrer : %1").arg(QString::fromStdString(err)));
        stop_->setEnabled(false);
    } else {
        status_->setText(tr("Surveillance en cours (point d'arrêt matériel)… Jouez pour que l'instruction s'exécute. "
                            "Une seule adresse : l'instruction ne sert qu'à cette valeur ; plusieurs : code partagé "
                            "(joueur et ennemis, par exemple)."));
    }
    auto selected = [this]() -> const ProbedAddress* {
        int row = table_->currentRow();
        return row >= 0 && row < static_cast<int>(rows_.size()) ? &rows_[static_cast<size_t>(row)] : nullptr;
    };
    connect(stop_, &QPushButton::clicked, this, [this] {
        watcher_.stop();
        stop_->setEnabled(false);
        status_->setText(tr("Arrêté. %n adresse(s) trouvée(s).", nullptr, static_cast<int>(rows_.size())));
    });
    connect(table_, &QTableWidget::currentCellChanged, this, [this, selected] {
        if (auto p = selected())
            regs_->setPlainText(tr("Dernier passage :\n\n") + QString::fromStdString(p->regs.toString(proc_.is64Bit())));
    });
    connect(hex, &QPushButton::clicked, this, [this, selected] {
        if (auto p = selected()) emit showInHex(p->address);
    });
    connect(add, &QPushButton::clicked, this, [this, selected] {
        if (auto p = selected()) emit addToTable(p->address, valueType());
    });
    auto* t = new QTimer(this);
    connect(t, &QTimer::timeout, this, &AccessListDialog::refresh);
    t->start(250);
}

AccessListDialog::~AccessListDialog() { watcher_.stop(); }

cm::ValueType AccessListDialog::valueType() const { return memoryValueType(ins_); }

QString AccessListDialog::valueText(uint64_t address) const { return memoryValueText(proc_, nullptr, address, ins_); }

void AccessListDialog::refresh()
{
    auto probed = watcher_.probed();
    // Ordre stable : les nouvelles adresses s'ajoutent à la fin.
    for (auto& p : probed) {
        auto it = std::find_if(rows_.begin(), rows_.end(), [&](const ProbedAddress& r) { return r.address == p.address; });
        if (it == rows_.end()) rows_.push_back(p);
        else *it = p;
    }
    table_->setRowCount(static_cast<int>(rows_.size()));
    const ProbedAddress* latest = nullptr;
    for (int r = 0; r < static_cast<int>(rows_.size()); ++r) {
        const auto& p = rows_[static_cast<size_t>(r)];
        if (!latest || p.count > latest->count) latest = &p;
        auto set = [&](int c, const QString& s) {
            auto* item = table_->item(r, c);
            if (!item) table_->setItem(r, c, item = new QTableWidgetItem);
            if (item->text() != s) item->setText(s);
        };
        set(0, QString::fromStdString(proc_.describeAddress(p.address)));
        set(1, QString::number(p.count));
        set(2, valueText(p.address));
    }
    if (latest) emit registersSeen(ins_.address, latest->regs);
    if (table_->currentRow() < 0 && !rows_.empty()) table_->selectRow(0);
}
