// Repris de CheatMagic (licence MIT).
#include "debuggerpanels.h"

#include "callstack.hpp"
#include "disasm.hpp"
#include "expression.hpp"
#include "process.hpp"
#include "style.h"
#include "symbols.hpp"
#include "types.hpp"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QFile>
#include <QFileDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QTabWidget>
#include <QTableWidget>
#include <QTextStream>
#include <QVBoxLayout>

#include <cstring>
#include <map>

using namespace cm;

namespace {

struct RegDef {
    const char* n64;
    const char* n32; // nullptr : n'existe pas en 32 bits
    uint64_t CpuRegisters::*field;
};
const RegDef kRegs[] = {
    {"RAX", "EAX", &CpuRegisters::rax}, {"RBX", "EBX", &CpuRegisters::rbx}, {"RCX", "ECX", &CpuRegisters::rcx},
    {"RDX", "EDX", &CpuRegisters::rdx}, {"RSI", "ESI", &CpuRegisters::rsi}, {"RDI", "EDI", &CpuRegisters::rdi},
    {"RBP", "EBP", &CpuRegisters::rbp}, {"RSP", "ESP", &CpuRegisters::rsp}, {"R8", nullptr, &CpuRegisters::r8},
    {"R9", nullptr, &CpuRegisters::r9},  {"R10", nullptr, &CpuRegisters::r10}, {"R11", nullptr, &CpuRegisters::r11},
    {"R12", nullptr, &CpuRegisters::r12}, {"R13", nullptr, &CpuRegisters::r13}, {"R14", nullptr, &CpuRegisters::r14},
    {"R15", nullptr, &CpuRegisters::r15}, {"RIP", "EIP", &CpuRegisters::rip}, {"RFLAGS", "EFLAGS", &CpuRegisters::rflags},
};

QString hex(uint64_t v, int width) { return QStringLiteral("%1").arg(v, width, 16, QLatin1Char('0')).toUpper(); }

QString flagsText(uint64_t f)
{
    static const std::pair<int, const char*> bits[] = {{0, "CF"}, {2, "PF"}, {4, "AF"}, {6, "ZF"}, {7, "SF"},
                                                        {8, "TF"}, {9, "IF"}, {10, "DF"}, {11, "OF"}};
    QStringList on;
    for (auto& [b, n] : bits)
        if (f & (1ull << b)) on << QString::fromLatin1(n);
    return on.join(' ');
}

QTableWidget* makeTable(const QStringList& headers)
{
    auto* t = new QTableWidget(0, static_cast<int>(headers.size()));
    t->setHorizontalHeaderLabels(headers);
    t->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    t->horizontalHeader()->setStretchLastSection(true);
    t->verticalHeader()->hide();
    t->setSelectionBehavior(QAbstractItemView::SelectRows);
    t->setSelectionMode(QAbstractItemView::SingleSelection);
    t->setEditTriggers(QAbstractItemView::NoEditTriggers);
    t->setFont(monospaceFont());
    t->verticalHeader()->setDefaultSectionSize(QFontMetrics(monospaceFont()).height() + 4);
    return t;
}

void setCell(QTableWidget* t, int r, int c, const QString& text, const QColor& color = QColor())
{
    auto* item = t->item(r, c);
    if (!item) t->setItem(r, c, item = new QTableWidgetItem);
    item->setText(text);
    item->setForeground(color.isValid() ? QBrush(color) : t->palette().text());
}

bool executableAt(const Process& proc, uint64_t a)
{
    for (auto& r : proc.regions())
        if (a >= r.base && a < r.end()) return r.executable;
    return false;
}

} // namespace

QString describeValue(const Process& proc, SymbolTable* symbols, uint64_t v)
{
    if (symbols)
        if (auto s = symbols->lookup(v))
            return QString::fromStdString(s->shortName) + (s->offset ? QStringLiteral("+%1").arg(s->offset, 0, 16).toUpper() : QString());
    if (proc.moduleAt(v)) return QString::fromStdString(proc.describeAddress(v));
    // Chaîne de caractères pointée.
    char buf[33] = {};
    if (v > 0x10000 && proc.read(v, buf, 32) > 0) {
        int n = 0;
        while (n < 32 && static_cast<unsigned char>(buf[n]) >= 0x20 && static_cast<unsigned char>(buf[n]) < 0x7F) ++n;
        if (n >= 4 && (n == 32 || buf[n] == 0))
            return QStringLiteral("\"%1%2\"").arg(QString::fromLatin1(buf, n), n == 32 ? QStringLiteral("…") : QString());
    }
    return {};
}

// ====================================================================== RegistersPanel

RegistersPanel::RegistersPanel(Process& proc, SymbolTable* symbols, QWidget* parent)
    : QWidget(parent), proc_(proc), symbols_(symbols)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(2, 2, 2, 2);
    auto* top = new QHBoxLayout;
    top->addWidget(new QLabel(tr("Thread :")));
    threads_ = new QComboBox;
    top->addWidget(threads_, 1);
    lay->addLayout(top);
    table_ = makeTable({tr("Registre"), tr("Valeur"), tr("Info")});
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    table_->setToolTip(tr("Double-clic : modifier la valeur (jeu arrêté). En rouge : modifié depuis l'arrêt précédent."));
    lay->addWidget(table_, 1);
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int r, int) { edit(r); });
    connect(table_, &QWidget::customContextMenuRequested, this, &RegistersPanel::contextMenu);
    connect(threads_, &QComboBox::activated, this, [this](int i) {
        if (!session_) return;
        const uint32_t tid = threads_->itemData(i).toUInt();
        session_->setCurrentThread(tid);
        emit threadChanged(tid);
        refresh(false);
    });
}

void RegistersPanel::clear()
{
    threads_->clear();
    table_->setRowCount(0);
    previous_.clear();
    shown_.clear();
}

void RegistersPanel::refresh(bool newStop)
{
    if (!session_ || !session_->stopped()) {
        table_->setEnabled(false);
        threads_->setEnabled(false);
        return;
    }
    table_->setEnabled(true);
    threads_->setEnabled(true);
    const uint32_t cur = session_->currentThread();
    if (newStop) {
        previous_ = shown_;
        shown_.clear();
        for (uint32_t tid : session_->threads())
            if (auto r = session_->registers(tid)) shown_[tid] = *r;
        threads_->clear();
        for (uint32_t tid : session_->threads()) {
            QString label = QString::number(tid);
            if (auto r = session_->registers(tid)) {
                QString where = describeValue(proc_, symbols_, r->rip);
                label += QStringLiteral("  ·  ") + (where.isEmpty() ? QString::fromStdString(hexAddress(r->rip)) : where);
            }
            threads_->addItem(label, tid);
            if (tid == cur) threads_->setCurrentIndex(threads_->count() - 1);
        }
    } else if (auto r = session_->registers(cur)) {
        shown_[cur] = *r;
    }
    auto it = shown_.find(cur);
    if (it == shown_.end()) return;
    const CpuRegisters& r = it->second;
    const CpuRegisters* prev = previous_.count(cur) ? &previous_[cur] : nullptr;
    const bool is64 = registersAre64(proc_, r); // programme 32 bits arrêté dans du code 64 bits (WoW64) : 64 bits
    const int width = is64 ? 16 : 8;
    int row = 0;
    table_->setRowCount(0);
    for (auto& def : kRegs) {
        if (!is64 && !def.n32) continue;
        table_->insertRow(row);
        const uint64_t v = r.*def.field;
        const bool changed = prev && (prev->*def.field) != v;
        setCell(table_, row, 0, QString::fromLatin1(is64 ? def.n64 : def.n32));
        setCell(table_, row, 1, hex(v, width), changed ? Colors::Changed : QColor());
        setCell(table_, row, 2, def.field == &CpuRegisters::rflags ? flagsText(v) : describeValue(proc_, symbols_, v), Colors::Dim);
        table_->item(row, 0)->setData(Qt::UserRole, static_cast<int>(&def - kRegs));
        ++row;
    }
    // Registres xmm (lecture seule) : valeur hexadécimale et quatre flottants.
    const XmmRegisters x = session_->xmm(cur);
    for (int i = 0; i < x.count; ++i) {
        table_->insertRow(row);
        const auto& b = x.xmm[static_cast<size_t>(i)];
        QString h;
        for (int k = 15; k >= 0; --k) h += QStringLiteral("%1").arg(b[static_cast<size_t>(k)], 2, 16, QLatin1Char('0')).toUpper();
        float f[4];
        double dd;
        std::memcpy(f, b.data(), 16);
        std::memcpy(&dd, b.data(), 8);
        QStringList lanes;
        for (float v : f) lanes << QString::fromStdString(formatFloat(v));
        setCell(table_, row, 0, QStringLiteral("XMM%1").arg(i));
        setCell(table_, row, 1, h);
        setCell(table_, row, 2, lanes.join(QStringLiteral("  ")), Colors::Dim);
        table_->item(row, 2)->setToolTip(tr("Flottants (4 × 32 bits) ; double bas : %1").arg(QString::fromStdString(formatDouble(dd))));
        table_->item(row, 0)->setData(Qt::UserRole, -1);
        ++row;
    }
}

void RegistersPanel::edit(int row)
{
    if (!session_ || !session_->stopped() || !table_->item(row, 0)) return;
    const int idx = table_->item(row, 0)->data(Qt::UserRole).toInt();
    if (idx < 0) return;
    const uint32_t tid = session_->currentThread();
    auto regs = session_->registers(tid);
    if (!regs) return;
    const auto& def = kRegs[idx];
    bool ok = false;
    QString text = QInputDialog::getText(this, tr("Modifier un registre"),
                                         tr("Nouvelle valeur de %1 (hexadécimal, #10 = décimal) :")
                                             .arg(QString::fromLatin1(registersAre64(proc_, *regs) ? def.n64 : def.n32)),
                                         QLineEdit::Normal, table_->item(row, 1)->text(), &ok);
    if (!ok) return;
    std::string err;
    auto v = evaluateAddress(&proc_, text.trimmed().toStdString(), &err);
    if (!v) {
        QMessageBox::warning(this, tr("Modifier un registre"), QString::fromStdString(err));
        return;
    }
    (*regs).*def.field = *v;
    if (!session_->setRegisters(tid, *regs, &err)) {
        QMessageBox::warning(this, tr("Modifier un registre"), QString::fromStdString(err));
        return;
    }
    refresh(false);
    emit registersChanged();
}

void RegistersPanel::contextMenu(const QPoint& pos)
{
    const int row = table_->rowAt(pos.y());
    if (row < 0 || !table_->item(row, 1)) return;
    const QString text = table_->item(row, 1)->text();
    const uint64_t v = text.toULongLong(nullptr, 16);
    const bool gpr = table_->item(row, 0)->data(Qt::UserRole).toInt() >= 0;
    QMenu m(this);
    if (gpr) {
        m.addAction(tr("Modifier…"), this, [this, row] { edit(row); });
        m.addAction(tr("Afficher dans le désassembleur"), this, [this, v] { emit showDisassembly(v); });
        m.addAction(tr("Afficher dans l'éditeur hexa"), this, [this, v] { emit showHex(v); });
        m.addSeparator();
    }
    m.addAction(tr("Copier la valeur"), this, [text] { QApplication::clipboard()->setText(text); });
    m.exec(table_->viewport()->mapToGlobal(pos));
}

// ====================================================================== StackPanel

StackPanel::StackPanel(Process& proc, SymbolTable* symbols, QWidget* parent) : QWidget(parent), proc_(proc), symbols_(symbols)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(2, 2, 2, 2);
    table_ = makeTable({tr("Adresse"), tr("Valeur"), tr("Info")});
    table_->setToolTip(tr("Double-clic : suivre la valeur (code dans le désassembleur, données dans l'éditeur hexa)."));
    lay->addWidget(table_);
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int r, int c) {
        if (!table_->item(r, 1)) return;
        const uint64_t a = c == 0 ? table_->item(r, 0)->data(Qt::UserRole).toULongLong()
                                  : table_->item(r, 1)->text().toULongLong(nullptr, 16);
        if (c != 0 && executableAt(proc_, a)) emit showDisassembly(a);
        else emit showHex(a);
    });
}

void StackPanel::clear() { table_->setRowCount(0); }

void StackPanel::showStack(uint64_t rsp, bool is64)
{
    const size_t ps = is64 ? 8 : 4;
    const int rows = 64;
    std::vector<uint8_t> buf(ps * rows);
    const size_t got = proc_.read(rsp, buf.data(), buf.size());
    table_->setRowCount(0);
    for (int i = 0; i < rows && (i + 1) * ps <= got; ++i) {
        uint64_t v = 0;
        std::memcpy(&v, buf.data() + static_cast<size_t>(i) * ps, ps);
        table_->insertRow(i);
        const QString off = i ? QStringLiteral("%1+%2").arg(is64 ? "RSP" : "ESP").arg(i * ps, 0, 16).toUpper()
                              : QString::fromLatin1(is64 ? "RSP" : "ESP");
        setCell(table_, i, 0, off);
        table_->item(i, 0)->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(rsp + static_cast<uint64_t>(i) * ps));
        table_->item(i, 0)->setToolTip(QString::fromStdString(hexAddress(rsp + static_cast<uint64_t>(i) * ps)));
        const QString info = describeValue(proc_, symbols_, v);
        // Adresse de retour probable : valeur qui pointe juste après un call.
        bool ret = false;
        if (executableAt(proc_, v))
            if (auto prev = previousInstruction(proc_, v); prev && prev->isCall && prev->end() == v) ret = true;
        setCell(table_, i, 1, hex(v, static_cast<int>(ps * 2)), ret ? Colors::Call : QColor());
        setCell(table_, i, 2, ret ? tr("retour vers %1").arg(info) : info, ret ? Colors::Call : Colors::Dim);
    }
}

// ====================================================================== BreakpointsPanel

BreakpointsPanel::BreakpointsPanel(Process& proc, QWidget* parent) : QWidget(parent), proc_(proc)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(2, 2, 2, 2);
    table_ = makeTable({tr("Adresse"), tr("Type"), tr("Condition"), tr("Passages")});
    lay->addWidget(table_, 1);
    auto* buttons = new QHBoxLayout;
    auto* cond = new QPushButton(tr("Condition…"));
    auto* regs = new QPushButton(tr("Modifier les registres…"));
    regs->setToolTip(tr("Au lieu d'arrêter le jeu, le point d'arrêt modifie des registres puis continue "
                        "(ex. : eax = #9999 juste avant l'écriture de la vie)."));
    auto* del = new QPushButton(tr("Supprimer"));
    auto* journal = new QPushButton(tr("Journal…"));
    auto* all = new QPushButton(tr("Tout supprimer"));
    buttons->addWidget(cond);
    buttons->addWidget(regs);
    buttons->addWidget(journal);
    buttons->addWidget(del);
    buttons->addStretch();
    buttons->addWidget(all);
    lay->addLayout(buttons);
    auto selected = [this]() -> const Breakpoint* {
        const int r = table_->currentRow();
        return r >= 0 && r < static_cast<int>(rows_.size()) ? &rows_[static_cast<size_t>(r)] : nullptr;
    };
    connect(cond, &QPushButton::clicked, this, [this, selected] {
        if (auto b = selected()) editCondition(b->id);
    });
    connect(regs, &QPushButton::clicked, this, [this, selected] {
        if (auto b = selected()) editAssignments(b->id);
    });
    connect(journal, &QPushButton::clicked, this, [this, selected] {
        if (auto b = selected()) editLogMessage(b->id);
    });
    connect(del, &QPushButton::clicked, this, [this, selected] {
        if (auto b = selected(); b && session_) {
            session_->removeBreakpoint(b->id);
            refresh();
            emit changed();
        }
    });
    connect(all, &QPushButton::clicked, this, [this] {
        if (!session_) return;
        for (auto& b : session_->breakpoints()) session_->removeBreakpoint(b.id);
        refresh();
        emit changed();
    });
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int r, int c) {
        if (r < 0 || r >= static_cast<int>(rows_.size())) return;
        const auto& b = rows_[static_cast<size_t>(r)];
        if (c == 2) editCondition(b.id);
        else if (b.kind == WatchKind::Execute) emit showDisassembly(b.address);
        else emit showHex(b.address);
    });
    connect(table_, &QTableWidget::itemChanged, this, [this](QTableWidgetItem* item) {
        if (updating_ || !session_ || item->column() != 0) return;
        const int r = item->row();
        if (r < 0 || r >= static_cast<int>(rows_.size())) return;
        std::string err;
        if (!session_->setBreakpointEnabled(rows_[static_cast<size_t>(r)].id, item->checkState() == Qt::Checked, &err) &&
            !err.empty())
            QMessageBox::warning(this, tr("Point d'arrêt"), QString::fromStdString(err));
        refresh();
        emit changed();
    });
}

void BreakpointsPanel::refresh()
{
    updating_ = true;
    rows_ = session_ && session_->attached() ? session_->breakpoints() : std::vector<Breakpoint>{};
    const int cur = table_->currentRow();
    table_->setRowCount(static_cast<int>(rows_.size()));
    for (int r = 0; r < static_cast<int>(rows_.size()); ++r) {
        const auto& b = rows_[static_cast<size_t>(r)];
        setCell(table_, r, 0, QString::fromStdString(proc_.describeAddress(b.address)));
        table_->item(r, 0)->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
        table_->item(r, 0)->setCheckState(b.enabled ? Qt::Checked : Qt::Unchecked);
        QString type = b.kind == WatchKind::Execute ? (b.hardware ? tr("Exécution (matériel)") : tr("Exécution (int3)"))
                     : b.kind == WatchKind::Write   ? tr("Écriture, %n octet(s)", nullptr, b.length)
                                                    : tr("Accès, %n octet(s)", nullptr, b.length);
        if (b.action == BreakpointAction::SetRegisters) type += tr(" → %1").arg(QString::fromStdString(b.assignments));
        else if (b.action == BreakpointAction::Log) type += tr(" → %1").arg(tr("journal"));
        setCell(table_, r, 1, type, b.action == BreakpointAction::SetRegisters ? Colors::Jump : QColor());
        setCell(table_, r, 2, QString::fromStdString(b.condition), Colors::Accent);
        setCell(table_, r, 3, QString::number(b.hits));
    }
    if (cur >= 0 && cur < table_->rowCount()) table_->selectRow(cur);
    updating_ = false;
}

void BreakpointsPanel::editCondition(int id)
{
    if (!session_) return;
    QString current;
    for (auto& b : rows_)
        if (b.id == id) current = QString::fromStdString(b.condition);
    for (;;) {
        bool ok = false;
        current = QInputDialog::getText(this, tr("Condition du point d'arrêt"),
                                        tr("S'arrêter seulement si (vide : toujours) :\n"
                                           "ex. : rax == 5   ·   rdi != 0 && [rdi+10] > #100   ·   ecx < 3 || edx == 0\n"
                                           "Nombres en hexadécimal (#10 = décimal), [x] lit 8 octets."),
                                        QLineEdit::Normal, current, &ok);
        if (!ok) return;
        std::string err;
        if (session_->setBreakpointCondition(id, current.toStdString(), &err)) break;
        QMessageBox::warning(this, tr("Condition du point d'arrêt"), QString::fromStdString(err));
    }
    refresh();
    emit changed();
}

void BreakpointsPanel::editAssignments(int id)
{
    if (!session_) return;
    QString current;
    for (auto& b : session_->breakpoints())
        if (b.id == id) current = QString::fromStdString(b.assignments);
    for (;;) {
        bool ok = false;
        current = QInputDialog::getText(this, tr("Modifier les registres à cet endroit"),
                                        tr("À chaque passage, sans arrêter le jeu (vide : redevient un arrêt normal) :\n"
                                           "ex. : eax = #9999   ·   rcx = rcx + 1; rdx = 0   ·   rip = rip + 3 (saute l'instruction)\n"
                                           "Hexadécimal par défaut (#10 = décimal), [x] lit 8 octets, valeurs lues avant les affectations.\n"
                                           "La condition du point d'arrêt s'applique aussi."),
                                        QLineEdit::Normal, current, &ok);
        if (!ok) return;
        std::string err;
        if (session_->setBreakpointAssignments(id, current.toStdString(), &err)) break;
        QMessageBox::warning(this, tr("Modifier les registres à cet endroit"), QString::fromStdString(err));
    }
    refresh();
    emit changed();
}

void BreakpointsPanel::editLogMessage(int id)
{
    if (!session_) return;
    QString current;
    for (const auto& b : session_->breakpoints())
        if (b.id == id) current = QString::fromStdString(b.logMessage);
    bool ok = false;
    const QString message = QInputDialog::getText(
        this, tr("Journal du point d'arrêt"),
        tr("Texte à ajouter au journal à chaque passage (vide : désactiver) :\n"
           "Variables : {address}, {thread}, {hits}, {rip}."),
        QLineEdit::Normal, current, &ok);
    if (!ok || !session_->setBreakpointLogMessage(id, message.toStdString())) return;
    refresh();
    emit changed();
}

// ====================================================================== TraceDialog

TraceDialog::TraceDialog(Process& proc, SymbolTable* symbols, std::vector<TraceEntry> log, QWidget* parent)
    : QDialog(parent), proc_(proc), log_(std::move(log))
{
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle(tr("Trace : %n instruction(s)", nullptr, static_cast<int>(log_.size())));
    resize(1000, 640);
    auto* lay = new QVBoxLayout(this);
    auto* bar = new QHBoxLayout;
    auto* filter = new QLineEdit;
    filter->setPlaceholderText(tr("Filtrer : texte cherché dans l'adresse, l'instruction, les registres ou la mémoire"));
    filter->setClearButtonEnabled(true);
    bar->addWidget(filter, 1);
    auto* shown = new QLabel;
    bar->addWidget(shown);
    auto* exportButton = new QPushButton(tr("Exporter en CSV…"));
    bar->addWidget(exportButton);
    lay->addLayout(bar);
    auto* tabs = new QTabWidget;
    auto* split = new QSplitter(Qt::Vertical);
    table_ = makeTable({tr("#"), tr("Adresse"), tr("Instruction"), tr("Registres modifiés"), tr("Mémoire")});
    split->addWidget(table_);
    regs_ = new QPlainTextEdit;
    regs_->setReadOnly(true);
    regs_->setFont(monospaceFont());
    split->addWidget(regs_);
    split->setSizes({420, 180});
    tabs->addTab(split, tr("Instructions"));
    auto* hot = makeTable({tr("Passages"), tr("Adresse"), tr("Instruction")});
    tabs->addTab(hot, tr("Adresses les plus exécutées"));
    lay->addWidget(tabs);
    auto changes = [](const CpuRegisters& a, const CpuRegisters& b) {
        QStringList out;
        for (auto& def : kRegs)
            if (def.field != &CpuRegisters::rip && def.field != &CpuRegisters::rflags && a.*def.field != b.*def.field)
                out << QStringLiteral("%1=%2").arg(QString::fromLatin1(def.n64).toLower()).arg(b.*def.field, 0, 16).toUpper().replace(QLatin1Char('R'), QLatin1Char('r'));
        return out.join(' ');
    };
    const bool is64 = proc_.is64Bit();
    // Instruction telle qu'elle était à son exécution (octets enregistrés), sinon relue en mémoire.
    auto textOf = [&](const TraceEntry& e) -> QString {
        if (e.length) {
            auto ins = disassemble(e.bytes.data(), e.length, e.address, is64, 1);
            if (!ins.empty()) return QString::fromStdString(ins.front().text());
        }
        auto ins = disassembleOne(proc_, e.address);
        return ins ? QString::fromStdString(ins->text()) : QStringLiteral("??");
    };
    auto whereOf = [&](uint64_t address) {
        QString where;
        if (symbols)
            if (auto s = symbols->lookup(address))
                where = QString::fromStdString(s->shortName) + (s->offset ? QStringLiteral("+%1").arg(s->offset, 0, 16).toUpper() : QString());
        return where.isEmpty() ? QString::fromStdString(proc_.describeAddress(address)) : where;
    };
    // « [adresse] valeur » pour une lecture, « [adresse] avant → après » pour une écriture.
    auto memoryOf = [](const TraceEntry& e) -> QString {
        if (!e.memSize) return {};
        const int digits = e.memSize * 2;
        const QString at = QStringLiteral("[%1]").arg(e.memAddress, 0, 16).toUpper();
        const QString before = QStringLiteral("%1").arg(e.memBefore, digits, 16, QLatin1Char('0')).toUpper();
        if (!e.memWrite) return at + QLatin1Char(' ') + before;
        if (!e.memDone) return at + QLatin1Char(' ') + before + QStringLiteral(" → ?");
        return at + QLatin1Char(' ') + before + QStringLiteral(" → ") + QStringLiteral("%1").arg(e.memAfter, digits, 16, QLatin1Char('0')).toUpper();
    };
    table_->setRowCount(static_cast<int>(log_.size()));
    std::map<uint64_t, std::pair<int, QString>> counts; // adresse → (passages, instruction)
    for (int i = 0; i < static_cast<int>(log_.size()); ++i) {
        const auto& e = log_[static_cast<size_t>(i)];
        const QString text = textOf(e);
        setCell(table_, i, 0, QString::number(i + 1), Colors::Dim);
        setCell(table_, i, 1, whereOf(e.address), proc_.moduleAt(e.address) ? Colors::Static : QColor());
        setCell(table_, i, 2, text);
        // Effet de l'instruction : registres modifiés avant l'entrée suivante.
        if (i + 1 < static_cast<int>(log_.size())) setCell(table_, i, 3, changes(e.regs, log_[static_cast<size_t>(i) + 1].regs), Colors::Changed);
        else setCell(table_, i, 3, QString());
        setCell(table_, i, 4, memoryOf(e), e.memWrite ? Colors::Changed : QColor());
        auto& c = counts[e.address];
        ++c.first;
        if (c.second.isEmpty()) c.second = text;
    }
    // Adresses les plus exécutées : dans un flot de contrôle aplati ou une machine virtuelle, le répartiteur
    // et les gestionnaires ressortent en tête.
    std::vector<std::pair<uint64_t, std::pair<int, QString>>> ranked(counts.begin(), counts.end());
    std::stable_sort(ranked.begin(), ranked.end(), [](auto& a, auto& b) { return a.second.first > b.second.first; });
    if (ranked.size() > 5000) ranked.resize(5000);
    hot->setRowCount(static_cast<int>(ranked.size()));
    for (int i = 0; i < static_cast<int>(ranked.size()); ++i) {
        setCell(hot, i, 0, QString::number(ranked[static_cast<size_t>(i)].second.first));
        setCell(hot, i, 1, whereOf(ranked[static_cast<size_t>(i)].first), Colors::Static);
        setCell(hot, i, 2, ranked[static_cast<size_t>(i)].second.second);
        hot->item(i, 1)->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(ranked[static_cast<size_t>(i)].first));
    }
    connect(hot, &QTableWidget::cellDoubleClicked, this, [this, hot](int r, int) {
        if (auto* item = hot->item(r, 1)) emit showDisassembly(item->data(Qt::UserRole).toULongLong());
    });
    // Lignes visibles : celles du suivi de données en cours, puis le filtre de texte.
    auto applyFilter = [this, shown, filter] {
        const QString needle = filter->text();
        int visible = 0;
        for (int r = 0; r < table_->rowCount(); ++r) {
            bool match = slice_.empty() || slice_[static_cast<size_t>(r)];
            if (match && !needle.isEmpty()) {
                match = false;
                for (int c = 1; c < table_->columnCount() && !match; ++c)
                    if (auto* item = table_->item(r, c)) match = item->text().contains(needle, Qt::CaseInsensitive);
            }
            table_->setRowHidden(r, !match);
            visible += match;
        }
        shown->setText(needle.isEmpty() && slice_.empty() ? QString() : tr("%1 sur %2").arg(visible).arg(table_->rowCount()));
    };
    connect(filter, &QLineEdit::textChanged, this, applyFilter);
    // Suivi de données : ne garde que les instructions liées à celle de la ligne choisie.
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(table_, &QTableWidget::customContextMenuRequested, this, [this, applyFilter, is64](const QPoint& pos) {
        const int row = table_->rowAt(pos.y());
        QMenu menu(this);
        auto follow = [&](bool backward, bool throughAddresses) {
            slice_.assign(log_.size(), false);
            for (size_t i : traceSlice(log_, static_cast<size_t>(row), is64, backward, 0, 0, throughAddresses)) slice_[i] = true;
            applyFilter();
            table_->scrollToItem(table_->item(row, 0));
        };
        if (row >= 0) {
            menu.addAction(tr("Suivre ce que cette instruction écrit"), this, [&] { follow(false, true); });
            menu.addAction(tr("Suivre ce qu'elle écrit, sans les indices de table"), this, [&] { follow(false, false); });
            menu.addAction(tr("Remonter à l'origine de ce qu'elle lit"), this, [&] { follow(true, false); });
            menu.addAction(tr("Remonter à l'origine, adresses comprises"), this, [&] { follow(true, true); });
        }
        if (!slice_.empty()) {
            menu.addSeparator();
            menu.addAction(tr("Afficher toute la trace"), this, [&] {
                slice_.clear();
                applyFilter();
                if (row >= 0) table_->scrollToItem(table_->item(row, 0));
            });
        }
        if (!menu.isEmpty()) menu.exec(table_->viewport()->mapToGlobal(pos));
    });
    connect(exportButton, &QPushButton::clicked, this, [this] {
        const QString path = QFileDialog::getSaveFileName(this, tr("Exporter la trace"), QStringLiteral("trace.csv"), tr("CSV (*.csv)"));
        if (path.isEmpty()) return;
        QFile f(path);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QMessageBox::warning(this, tr("Exporter la trace"), f.errorString());
            return;
        }
        // Lignes visibles seulement : l'export suit le filtre.
        QTextStream out(&f);
        QStringList head;
        for (int c = 0; c < table_->columnCount(); ++c) head << table_->horizontalHeaderItem(c)->text();
        out << head.join(';') << '\n';
        for (int r = 0; r < table_->rowCount(); ++r) {
            if (table_->isRowHidden(r)) continue;
            QStringList cells;
            for (int c = 0; c < table_->columnCount(); ++c) {
                QString t = table_->item(r, c) ? table_->item(r, c)->text() : QString();
                if (t.contains(';') || t.contains('"')) t = '"' + t.replace('"', QStringLiteral("\"\"")) + '"';
                cells << t;
            }
            out << cells.join(';') << '\n';
        }
    });
    connect(table_, &QTableWidget::currentCellChanged, this, [this](int r) {
        if (r < 0 || r >= static_cast<int>(log_.size())) return;
        regs_->setPlainText(tr("Avant l'instruction %1 (thread %2) :\n\n").arg(r + 1).arg(log_[static_cast<size_t>(r)].threadId) +
                            QString::fromStdString(log_[static_cast<size_t>(r)].regs.toString(proc_.is64Bit())));
    });
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int r, int) {
        if (r >= 0 && r < static_cast<int>(log_.size())) emit showDisassembly(log_[static_cast<size_t>(r)].address);
    });
    if (!log_.empty()) table_->selectRow(0);
}
