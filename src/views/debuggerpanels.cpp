#include "debuggerpanels.h"

#include "callstack.hpp"
#include "disasm.hpp"
#include "expression.hpp"
#include "icons.h"
#include "process.hpp"
#include "style.h"
#include "analysis.hpp"
#include "symbols.hpp"
#include "types.hpp"
#include "valuepreview.h"

#include <QAction>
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
#include <QStyledItemDelegate>
#include <QTabWidget>
#include <QAbstractTableModel>
#include <QTableView>
#include <QTableWidget>
#include <QTimer>
#include <QTextStream>
#include <QVBoxLayout>

#include <algorithm>
#include <cstring>
#include <map>
#include <optional>
#include <unordered_map>
#include <utility>

using namespace cm;

namespace {

struct RegDef {
    const char* n64;
    const char* n32; // nullptr : n'existe pas en 32 bits
    uint64_t CpuRegisters::*field;
};
// L'instruction courante d'abord : c'est ce qu'on cherche en premier.
const RegDef kRegs[] = {
    {"RIP", "EIP", &CpuRegisters::rip},
    {"RAX", "EAX", &CpuRegisters::rax}, {"RBX", "EBX", &CpuRegisters::rbx}, {"RCX", "ECX", &CpuRegisters::rcx},
    {"RDX", "EDX", &CpuRegisters::rdx}, {"RSI", "ESI", &CpuRegisters::rsi}, {"RDI", "EDI", &CpuRegisters::rdi},
    {"RBP", "EBP", &CpuRegisters::rbp}, {"RSP", "ESP", &CpuRegisters::rsp}, {"R8", nullptr, &CpuRegisters::r8},
    {"R9", nullptr, &CpuRegisters::r9},  {"R10", nullptr, &CpuRegisters::r10}, {"R11", nullptr, &CpuRegisters::r11},
    {"R12", nullptr, &CpuRegisters::r12}, {"R13", nullptr, &CpuRegisters::r13}, {"R14", nullptr, &CpuRegisters::r14},
    {"R15", nullptr, &CpuRegisters::r15}, {"RFLAGS", "EFLAGS", &CpuRegisters::rflags},
};

QString hex(uint64_t v, int width) { return QStringLiteral("%1").arg(v, width, 16, QLatin1Char('0')).toUpper(); }

// Indicateurs toujours visibles au-dessus du tableau, les plus consultés d'abord.
constexpr const char* kShownFlags[] = {"ZF", "CF", "SF", "OF", "PF", "AF", "DF"};

QString flagMeaning(const QString& name)
{
    if (name == QLatin1String("ZF")) return QObject::tr("ZF : le dernier résultat est nul (ou les deux valeurs comparées sont égales)");
    if (name == QLatin1String("CF")) return QObject::tr("CF : retenue (comparaison non signée : plus petit)");
    if (name == QLatin1String("SF")) return QObject::tr("SF : le dernier résultat est négatif");
    if (name == QLatin1String("OF")) return QObject::tr("OF : dépassement en calcul signé");
    if (name == QLatin1String("PF")) return QObject::tr("PF : nombre pair de bits à 1 dans l'octet bas");
    if (name == QLatin1String("AF")) return QObject::tr("AF : retenue entre les deux moitiés de l'octet bas");
    return QObject::tr("DF : les copies de chaînes vont vers les adresses basses");
}

// Place à droite du texte : sans elle, une case à cocher et sa bordure rognent les derniers caractères.
class RoomyDelegate : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        return QStyledItemDelegate::sizeHint(option, index) + QSize(16, 0);
    }
};

QString flagsText(uint64_t f)
{
    QStringList on;
    for (const auto& flag : x86FlagBits)
        if (f & (1ull << flag.bit)) on << QString::fromLatin1(flag.name);
    return on.join(' ');
}

QTableWidget* makeTable(const QStringList& headers)
{
    auto* t = new QTableWidget(0, static_cast<int>(headers.size()));
    t->setHorizontalHeaderLabels(headers);
    t->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    t->horizontalHeader()->setStretchLastSection(true);
    t->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    t->verticalHeader()->hide();
    t->setWordWrap(false); // sinon un nom trop long disparaît en entier (« retour vers … »)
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
    item->setFont(monospaceFont()); // la feuille de style l'emporte sur la police du tableau
    item->setForeground(color.isValid() ? QBrush(color) : t->palette().text());
}

bool executableAt(const Process& proc, uint64_t a)
{
    for (auto& r : proc.regions())
        if (a >= r.base && a < r.end()) return r.executable;
    return false;
}

} // namespace

QString describeValue(const Process& proc, SymbolTable* symbols, const AnalysisLookup& analysis, uint64_t v)
{
    const auto an = analysis ? analysis(v) : nullptr;
    if (const std::string name = symbolicName(symbols, an.get(), v); !name.empty()) return QString::fromStdString(name);
    if (proc.moduleAt(v)) return QString::fromStdString(proc.describeAddress(v));
    // Chaîne de caractères pointée.
    char buf[33] = {};
    if (v > 0x10000 && proc.read(v, buf, 32) > 0) {
        int n = 0;
        while (n < 32 && static_cast<unsigned char>(buf[n]) >= 0x20 && static_cast<unsigned char>(buf[n]) < 0x7F) ++n;
        // Un pointeur peut avoir l'air d'un texte court : 0x0000556551467060 s'écrit « `pFQeU » suivi de zéros. Si les
        // caractères tiennent dans un mot de la taille d'un pointeur et que ce mot mène à de la mémoire du programme,
        // c'est un pointeur.
        const size_t word = proc.is64Bit() ? 8 : 4;
        uint64_t asPointer = 0;
        std::memcpy(&asPointer, buf, word);
        const auto regions = n < static_cast<int>(word) ? proc.regions() : std::vector<MemoryRegion>{};
        const bool pointer = std::any_of(regions.begin(), regions.end(), [&](const MemoryRegion& r) { return r.readable && asPointer >= r.base && asPointer < r.end(); });
        if (n >= 4 && (n == 32 || buf[n] == 0) && !pointer)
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
    auto* flags = new QHBoxLayout;
    flags->setContentsMargins(4, 0, 4, 0);
    flags->setSpacing(4);
    for (const char* name : kShownFlags) {
        auto* l = new QLabel(QString::fromLatin1(name));
        l->setObjectName(QStringLiteral("flag%1").arg(QString::fromLatin1(name)));
        l->setAlignment(Qt::AlignCenter);
        l->setToolTip(flagMeaning(QString::fromLatin1(name)));
        flags->addWidget(l, 1);
        flags_.push_back(l);
    }
    lay->addLayout(flags);
    showFlags(std::nullopt, 0);
    table_ = makeTable({tr("Registre"), tr("Valeur"), tr("Info")});
    // « Valeur » suit les registres généraux : les xmm, deux fois plus longs, débordent sur « Info ».
    table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Interactive);
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    table_->setToolTip(tr("Double-clic : modifier la valeur (jeu arrêté). En rouge : modifié depuis l'arrêt précédent "
                          "(rien n'est coloré quand plus de la moitié des registres ont changé)."));
    lay->addWidget(table_, 1);
    installPreview(
        table_,
        [this](int row, int column) -> std::optional<uint64_t> {
            const int idx = table_->item(row, 0)->data(Qt::UserRole).toInt();
            if (column == 0 || idx < 0 || kRegs[idx].field == &CpuRegisters::rflags) return std::nullopt;
            return table_->item(row, 1)->text().toULongLong(nullptr, 16);
        },
        [this](uint64_t v) { return previewAddress(proc_, symbols_, analysis_, v, valueDigits_ != 8); });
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

void RegistersPanel::showFlags(std::optional<uint64_t> value, uint64_t changed)
{
    for (QLabel* l : flags_) {
        const QString name = l->text();
        uint64_t bit = 0;
        for (const auto& f : x86FlagBits)
            if (name == QLatin1String(f.name)) bit = 1ull << f.bit;
        const bool on = value && (*value & bit);
        const QColor color = !value ? theme::surfaces().Border : (changed & bit) ? Colors::Changed : on ? Colors::Accent : Colors::Dim;
        l->setProperty("on", on);
        l->setStyleSheet(QStringLiteral("QLabel { color: %1; border: 1px solid %2; border-radius: 3px; padding: 1px; font-weight: %3; }")
                             .arg(color.name(), on ? color.name() : theme::surfaces().Border.name(), on ? QStringLiteral("700") : QStringLiteral("400")));
    }
}

void RegistersPanel::clear()
{
    showFlags(std::nullopt, 0);
    threads_->clear();
    table_->setRowCount(0);
    previous_.clear();
    shownStop_ = 0;
    shown_.clear();
}

QString RegistersPanel::threadLabel(uint32_t tid) const
{
    QString label = QString::number(tid);
    if (auto r = session_->registers(tid)) {
        const QString where = describeValue(proc_, symbols_, analysis_, r->rip);
        label += QStringLiteral("  ·  ") + (where.isEmpty() ? QString::fromStdString(hexAddress(r->rip)) : where);
    }
    return label;
}

void RegistersPanel::refreshNames()
{
    if (!session_ || !session_->stopped()) return;
    for (int i = 0; i < threads_->count(); ++i) threads_->setItemText(i, threadLabel(threads_->itemData(i).toUInt()));
    const auto it = shown_.find(session_->currentThread());
    if (it == shown_.end()) return;
    for (int row = 0; row < table_->rowCount(); ++row) {
        const int idx = table_->item(row, 0)->data(Qt::UserRole).toInt();
        if (idx < 0 || kRegs[idx].field == &CpuRegisters::rflags) continue;
        setCell(table_, row, 2, describeChain(proc_, symbols_, analysis_, it->second.*kRegs[idx].field, valueDigits_ != 8), Colors::Dim);
    }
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
        // Deux pas très rapprochés : le premier événement lit déjà les registres du second, qui n'est pas un nouvel état.
        const auto stop = session_->lastStop();
        const uint64_t sequence = stop ? stop->sequence : 0;
        if (!sequence || sequence != shownStop_) previous_ = shown_;
        shownStop_ = sequence;
        shown_.clear();
        for (uint32_t tid : session_->threads())
            if (auto r = session_->registers(tid)) shown_[tid] = *r;
        threads_->clear();
        for (uint32_t tid : session_->threads()) {
            threads_->addItem(threadLabel(tid), tid);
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
    // Après un long trajet, presque tout a changé : tout colorer n'apprendrait plus rien.
    int counted = 0, differ = 0;
    for (auto& def : kRegs) {
        if ((!is64 && !def.n32) || def.field == &CpuRegisters::rip || def.field == &CpuRegisters::rflags) continue;
        ++counted;
        differ += prev && prev->*def.field != r.*def.field;
    }
    if (differ * 2 > counted) prev = nullptr;
    showFlags(r.rflags, prev ? prev->rflags ^ r.rflags : 0);
    if (valueDigits_ != width) {
        valueDigits_ = width;
        table_->setColumnWidth(1, (width + 2) * QFontMetrics(monospaceFont()).horizontalAdvance(QLatin1Char('0')) + 14);
    }
    int row = 0;
    table_->clearSpans();
    table_->setRowCount(0);
    for (auto& def : kRegs) {
        if (!is64 && !def.n32) continue;
        table_->insertRow(row);
        const uint64_t v = r.*def.field;
        // rip change à chaque pas : le colorer n'apprendrait rien.
        const bool changed = prev && def.field != &CpuRegisters::rip && (prev->*def.field) != v;
        setCell(table_, row, 0, QString::fromLatin1(is64 ? def.n64 : def.n32));
        setCell(table_, row, 1, hex(v, width), changed ? Colors::Changed : QColor());
        setCell(table_, row, 2, def.field == &CpuRegisters::rflags ? flagsText(v) : describeChain(proc_, symbols_, analysis_, v, is64), Colors::Dim);
        if (changed) table_->item(row, 1)->setToolTip(tr("Avant : %1").arg(hex(prev->*def.field, width)));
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
        // Sur toute la largeur : les flottants d'abord (lisibles), puis les octets.
        const bool zero = h.count(QLatin1Char('0')) == h.size();
        setCell(table_, row, 1, zero ? QStringLiteral("0") : lanes.join(QStringLiteral("  ")) + QStringLiteral("   ") + h,
                zero ? Colors::Dim : QColor());
        table_->item(row, 1)->setData(Qt::UserRole, h);
        table_->item(row, 1)->setToolTip(h + QLatin1Char('\n') + tr("Flottants (4 × 32 bits) ; double bas : %1").arg(QString::fromStdString(formatDouble(dd))));
        table_->setSpan(row, 1, 1, 2);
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
    const QString bytes = table_->item(row, 1)->data(Qt::UserRole).toString(); // xmm : les octets seuls
    const QString text = bytes.isEmpty() ? table_->item(row, 1)->text() : bytes;
    const uint64_t v = text.toULongLong(nullptr, 16);
    const bool gpr = table_->item(row, 0)->data(Qt::UserRole).toInt() >= 0;
    QMenu m(this);
    if (gpr) {
        m.addAction(tr("Modifier…"), this, [this, row] { edit(row); });
        m.addAction(tr("Afficher dans le désassembleur"), this, [this, v] { emit showDisassembly(v); });
        m.addAction(tr("Afficher dans l'éditeur hexa"), this, [this, v] { emit showHex(v); });
        m.addSeparator();
        m.addAction(theme::icon("lab"), tr("Essayer une autre valeur dans le Labo"), this, [this, v, name = table_->item(row, 0)->text().trimmed().toLower()] { emit labChange(name, v); });
        uint8_t probe = 0;
        if (proc_.read(v, &probe, 1) == 1)
            m.addAction(theme::icon("lab"), tr("Étudier les octets désignés dans le Labo"), this, [this, v] { emit labBytes(v); });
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
    table_->setToolTip(tr("Double-clic : suivre la valeur (code dans le désassembleur, données dans l'éditeur hexa). "
                          "En rouge : modifié depuis l'arrêt précédent."));
    lay->addWidget(table_);
    installPreview(
        table_,
        [this](int row, int column) -> std::optional<uint64_t> {
            if (column == 0) return std::nullopt; // l'infobulle donne l'adresse de la case
            return table_->item(row, 1)->text().toULongLong(nullptr, 16);
        },
        [this](uint64_t v) { return previewAddress(proc_, symbols_, analysis_, v, is64_); });
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int r, int c) {
        if (!table_->item(r, 1)) return;
        const uint64_t a = c == 0 ? table_->item(r, 0)->data(Qt::UserRole).toULongLong()
                                  : table_->item(r, 1)->text().toULongLong(nullptr, 16);
        if (c != 0 && executableAt(proc_, a)) emit showDisassembly(a);
        else emit showHex(a);
    });
}

void StackPanel::clear() { table_->setRowCount(0); } // les valeurs vues restent : elles servent à l'arrêt suivant

void StackPanel::showStack(uint64_t rsp, bool is64, uint64_t stop)
{
    if (stop != shownStop_) {
        previous_ = std::exchange(shown_, {});
        shownStop_ = stop;
    }
    is64_ = is64;
    const size_t ps = is64 ? 8 : 4;
    const int rows = 64;
    std::vector<uint8_t> buf(ps * rows);
    const size_t got = proc_.read(rsp, buf.data(), buf.size());
    // Sous rsp aussi : la case que le prochain « push » ou « call » va écrire.
    constexpr uint64_t below = 16;
    for (uint64_t i = 1; i <= below; ++i) {
        uint64_t v = 0;
        if (proc_.readExact(rsp - i * ps, &v, ps)) shown_[rsp - i * ps] = v;
    }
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
        const QString info = describeChain(proc_, symbols_, analysis_, v, is64);
        const uint64_t slot = rsp + static_cast<uint64_t>(i) * ps;
        shown_[slot] = v;
        const auto before = previous_.find(slot);
        const bool changed = before != previous_.end() && before->second != v;
        // Adresse de retour probable : valeur qui pointe juste après un call.
        bool ret = false;
        if (executableAt(proc_, v))
            if (auto prev = previousInstruction(proc_, v); prev && prev->isCall && prev->end() == v) ret = true;
        setCell(table_, i, 1, hex(v, static_cast<int>(ps * 2)), changed ? Colors::Changed : ret ? Colors::Call : QColor());
        if (changed) table_->item(i, 1)->setToolTip(tr("Avant : %1").arg(hex(before->second, static_cast<int>(ps * 2))));
        setCell(table_, i, 2, ret ? tr("retour vers %1").arg(info) : info, ret ? Colors::Call : Colors::Dim);
    }
}

// ====================================================================== BreakpointsPanel

BreakpointsPanel::BreakpointsPanel(Process& proc, SymbolTable* symbols, QWidget* parent)
    : QWidget(parent), proc_(proc), symbols_(symbols)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(2, 2, 2, 2);
    // Colonne 0 : petite corbeille ; colonne 1 : case d'activation et adresse. Le reste des actions
    // (condition, registres, journal, import, export) passe par le clic droit : le panneau reste compact.
    table_ = makeTable({QString(), tr("Adresse"), tr("Type"), tr("Condition"), tr("Passages")});
    table_->setItemDelegateForColumn(1, new RoomyDelegate(table_));
    table_->horizontalHeaderItem(0)->setToolTip(tr("Supprimer"));
    table_->horizontalHeader()->setToolTip(tr("Clic droit : condition, registres, journal, importer, exporter. Suppr : supprimer."));
    lay->addWidget(table_, 1);
    auto rowAt = [this](int r) -> const Breakpoint* {
        return r >= 0 && r < static_cast<int>(rows_.size()) ? &rows_[static_cast<size_t>(r)] : nullptr;
    };
    auto remove = [this](int id) {
        if (!session_) return;
        session_->removeBreakpoint(id);
        refresh();
        emit changed();
    };
    auto removeAll = [this] {
        if (!session_) return;
        for (auto& b : session_->breakpoints()) session_->removeBreakpoint(b.id);
        refresh();
        emit changed();
    };
    connect(table_, &QTableWidget::cellClicked, this, [rowAt, remove](int r, int c) {
        if (c != 0) return;
        if (auto b = rowAt(r)) remove(b->id);
    });
    auto* del = new QAction(table_);
    del->setShortcut(QKeySequence::Delete);
    del->setShortcutContext(Qt::WidgetShortcut);
    table_->addAction(del);
    connect(del, &QAction::triggered, this, [this, rowAt, remove] {
        if (auto b = rowAt(table_->currentRow())) remove(b->id);
    });
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(table_, &QWidget::customContextMenuRequested, this, [this, rowAt, remove, removeAll](const QPoint& pos) {
        const QModelIndex idx = table_->indexAt(pos);
        const Breakpoint* b = idx.isValid() ? rowAt(idx.row()) : nullptr;
        QMenu m(this);
        if (b) {
            const int id = b->id;
            const bool enabled = b->enabled;
            const uint64_t address = b->address;
            const bool code = b->kind == WatchKind::Execute;
            m.addAction(enabled ? tr("Désactiver") : tr("Activer"), this, [this, id, enabled] {
                if (!session_) return;
                std::string err;
                if (!session_->setBreakpointEnabled(id, !enabled, &err) && !err.empty())
                    QMessageBox::warning(this, tr("Point d'arrêt"), QString::fromStdString(err));
                refresh();
                emit changed();
            });
            m.addAction(tr("Condition…"), this, [this, id] { editCondition(id); });
            auto* regs = m.addAction(tr("Modifier les registres…"), this, [this, id] { editAssignments(id); });
            regs->setToolTip(tr("Au lieu d'arrêter le jeu, le point d'arrêt modifie des registres puis continue "
                                "(ex. : eax = #9999 juste avant l'écriture de la vie)."));
            m.addAction(icon("log"), tr("Journal…"), this, [this, id] { editLogMessage(id); });
            m.addAction(code ? icon("cpu") : icon("hex"), code ? tr("Afficher dans le code") : tr("Afficher en mémoire"), this,
                        [this, address, code] { code ? emit showDisassembly(address) : emit showHex(address); });
            m.addSeparator();
            m.addAction(icon("trash"), tr("Supprimer"), this, [remove, id] { remove(id); });
            m.addSeparator();
        }
        m.addAction(tr("Importer…"), this, &BreakpointsPanel::importRequested)
            ->setToolTip(tr("Ajoute les points d'arrêt d'un fichier exporté (JSON ou CSV)."));
        auto* ex = m.addAction(tr("Exporter…"), this, &BreakpointsPanel::exportRequested);
        ex->setToolTip(tr("Enregistre la liste des points d'arrêt en JSON ou en CSV."));
        ex->setEnabled(!rows_.empty());
        m.addAction(tr("Tout supprimer"), this, removeAll)->setEnabled(!rows_.empty());
        m.setToolTipsVisible(true);
        m.exec(table_->viewport()->mapToGlobal(pos));
    });
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int r, int c) {
        if (r < 0 || r >= static_cast<int>(rows_.size()) || c == 0) return;
        const auto& b = rows_[static_cast<size_t>(r)];
        if (c == 3) editCondition(b.id);
        else if (b.kind == WatchKind::Execute) emit showDisassembly(b.address);
        else emit showHex(b.address);
    });
    connect(table_, &QTableWidget::itemChanged, this, [this](QTableWidgetItem* item) {
        if (updating_ || !session_ || item->column() != 1) return;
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
        setCell(table_, r, 0, QString());
        table_->item(r, 0)->setIcon(icon("trash"));
        table_->item(r, 0)->setToolTip(tr("Supprimer"));
        // Nom de la fonction ou de la variable, comme dans le CPU ; l'adresse complète en infobulle.
        const QString place = QString::fromStdString(proc_.describeAddress(b.address));
        const auto an = analysis_ ? analysis_(b.address) : nullptr;
        const QString name = QString::fromStdString(symbolicName(symbols_, an.get(), b.address));
        setCell(table_, r, 1, name.isEmpty() ? place : name);
        table_->item(r, 1)->setToolTip(place + QLatin1Char('\n') + QString::fromStdString(hexAddress(b.address)));
        table_->item(r, 1)->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
        table_->item(r, 1)->setCheckState(b.enabled ? Qt::Checked : Qt::Unchecked);
        QString type = b.kind == WatchKind::Execute ? (b.hardware ? tr("Exécution (matériel)") : tr("Exécution (int3)"))
                     : b.kind == WatchKind::Write   ? tr("Écriture, %n octet(s)", nullptr, b.length)
                                                    : tr("Accès, %n octet(s)", nullptr, b.length);
        if (b.action == BreakpointAction::SetRegisters) type += tr(" → %1").arg(QString::fromStdString(b.assignments));
        else if (b.action == BreakpointAction::Log) type += tr(" → %1").arg(tr("journal"));
        setCell(table_, r, 2, type, b.action == BreakpointAction::SetRegisters ? Colors::Jump : QColor());
        setCell(table_, r, 3, QString::fromStdString(b.condition), Colors::Accent);
        setCell(table_, r, 4, QString::number(b.hits));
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
                                           "Nombres en hexadécimal (#10 = décimal), [x] lit 8 octets.\n"
                                           "En Lua : lua: regs.rdi % 4 == 2   (registres dans regs, nombres décimaux)"),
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
           "Variables : {address}, {thread}, {hits}, {rip}.\n"
           "Expressions, en hexadécimal : {rax}, {[rbp-8]} ; suffixes :1 :2 :4 (taille), :d (décimal), :s (chaîne)."),
        QLineEdit::Normal, current, &ok);
    if (!ok || !session_->setBreakpointLogMessage(id, message.toStdString())) return;
    refresh();
    emit changed();
}

// ====================================================================== TraceDialog

namespace {

// Modèle paresseux de la trace : une ligne par instruction retenue, dont le texte n'est calculé que lorsqu'elle
// est affichée (ou cherchée). Une trace d'un million d'instructions s'ouvre ainsi aussitôt.
class TraceModel : public QAbstractTableModel {
public:
    TraceModel(Process& proc, SymbolTable* symbols, const std::vector<TraceEntry>& log, QObject* parent)
        : QAbstractTableModel(parent), proc_(proc), symbols_(symbols), log_(log), is64_(proc.is64Bit())
    {
        rows_.resize(log_.size());
        for (size_t i = 0; i < rows_.size(); ++i) rows_[i] = static_cast<uint32_t>(i);
    }

    struct Decoded {
        std::array<uint8_t, 15> bytes{};
        uint8_t length = 0;
        QString text, mnemonic;
        bool call = false, jump = false, ret = false, conditional = false;
    };

    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : static_cast<int>(rows_.size()); }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 5; }
    QVariant headerData(int section, Qt::Orientation o, int role) const override
    {
        if (o != Qt::Horizontal || role != Qt::DisplayRole) return {};
        switch (section) {
        case 0: return QStringLiteral("#");
        case 1: return TraceDialog::tr("Adresse");
        case 2: return TraceDialog::tr("Instruction");
        case 3: return TraceDialog::tr("Registres modifiés");
        default: return TraceDialog::tr("Mémoire");
        }
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (!index.isValid() || index.row() >= static_cast<int>(rows_.size())) return {};
        const size_t i = rows_[static_cast<size_t>(index.row())];
        if (role == Qt::DisplayRole) return cell(i, index.column());
        if (role == Qt::ForegroundRole) {
            switch (index.column()) {
            case 0: return QBrush(Colors::Dim);
            case 1: return inModule(log_[i].address) ? QVariant(QBrush(Colors::Static)) : QVariant();
            case 3: return QBrush(Colors::Changed);
            case 4: return log_[i].memWrite ? QVariant(QBrush(Colors::Changed)) : QVariant();
            default: return {};
            }
        }
        return {};
    }

    // Texte d'une cellule de l'entrée 'i' de la trace.
    QString cell(size_t i, int column) const
    {
        const TraceEntry& e = log_[i];
        switch (column) {
        case 0: return QString::number(i + 1);
        case 1: return where(e.address);
        case 2: return decoded(e).text;
        case 3: return i + 1 < log_.size() ? changes(e.regs, log_[i + 1].regs) : QString(); // effet de l'instruction
        default: return memory(e);
        }
    }
    // Instruction telle qu'elle était à son exécution (octets enregistrés), sinon relue en mémoire. Décodée une
    // fois par adresse, tant que ses octets ne changent pas (code qui se modifie).
    const Decoded& decoded(const TraceEntry& e) const
    {
        Decoded& d = decoded_[e.address];
        if (!d.text.isEmpty() && d.length == e.length && d.bytes == e.bytes) return d;
        d.bytes = e.bytes;
        d.length = e.length;
        std::optional<Instruction> ins;
        if (e.length) {
            auto list = disassemble(e.bytes.data(), e.length, e.address, is64_, 1);
            if (!list.empty()) ins = list.front();
        }
        if (!ins) ins = disassembleOne(proc_, e.address);
        d.text = ins ? QString::fromStdString(ins->text()) : QStringLiteral("??");
        d.mnemonic = ins ? QString::fromStdString(ins->mnemonic) : QString();
        d.call = ins && ins->isCall;
        d.jump = ins && ins->isJump && !ins->isCall;
        d.ret = ins && ins->isRet;
        d.conditional = ins && ins->conditional;
        return d;
    }
    QString where(uint64_t address) const
    {
        auto it = where_.find(address);
        if (it != where_.end()) return it->second;
        QString w = QString::fromStdString(symbolicName(symbols_, nullptr, address));
        if (w.isEmpty()) w = QString::fromStdString(proc_.describeAddress(address));
        return where_.emplace(address, w).first->second;
    }
    static QString changes(const CpuRegisters& a, const CpuRegisters& b)
    {
        QStringList out;
        for (auto& def : kRegs)
            if (def.field != &CpuRegisters::rip && def.field != &CpuRegisters::rflags && a.*def.field != b.*def.field)
                out << QString::fromLatin1(def.n64).toLower() + QLatin1Char('=') + QString::number(b.*def.field, 16).toUpper();
        return out.join(' ');
    }
    // « [adresse] valeur » pour une lecture, « [adresse] avant → après » pour une écriture.
    // Second accès (source de movs, pile de push [x]) à la suite, après « ; ».
    static QString memory(const TraceEntry& e)
    {
        if (!e.memSize) return {};
        // Accès SSE / AVX (span) : seuls les 8 premiers octets sont relevés, la suite est marquée « … ».
        auto one = [&](uint64_t address, uint8_t size, uint8_t span, bool write, uint64_t before, uint64_t after) {
            const int digits = size * 2;
            const QString more = span ? QStringLiteral("…(%1)").arg(span) : QString();
            const QString at = QStringLiteral("[%1]").arg(address, 0, 16).toUpper();
            const QString b = QStringLiteral("%1").arg(before, digits, 16, QLatin1Char('0')).toUpper() + more;
            if (!write) return at + QLatin1Char(' ') + b;
            if (!e.memDone) return at + QLatin1Char(' ') + b + QStringLiteral(" → ?");
            return at + QLatin1Char(' ') + b + QStringLiteral(" → ") + QStringLiteral("%1").arg(after, digits, 16, QLatin1Char('0')).toUpper() + more;
        };
        // Accès SSE / AVX relevé en entier : ses octets, en ordre mémoire.
        QString out;
        if (const std::string before = cm::wideHex(e, false); !before.empty()) {
            out = QStringLiteral("[%1] %2").arg(e.memAddress, 0, 16).toUpper().arg(QString::fromStdString(before));
            if (e.memWrite) {
                const std::string after = cm::wideHex(e, true);
                out += QStringLiteral(" → ") + (after.empty() ? QStringLiteral("?") : QString::fromStdString(after));
            }
        } else {
            out = one(e.memAddress, e.memSize, e.memSpan, e.memWrite, e.memBefore, e.memAfter);
        }
        if (e.mem2Size) out += QStringLiteral(" ; ") + one(e.mem2Address, e.mem2Size, e.mem2Span, e.mem2Write, e.mem2Before, e.mem2After);
        return out;
    }

    size_t logIndex(int row) const { return rows_[static_cast<size_t>(row)]; }
    // Ligne de l'entrée 'i' (-1 : elle n'est pas affichée).
    int rowOf(size_t i) const
    {
        auto it = std::lower_bound(rows_.begin(), rows_.end(), static_cast<uint32_t>(i));
        return it != rows_.end() && *it == i ? static_cast<int>(it - rows_.begin()) : -1;
    }

    // Lignes affichées : celles de 'slice' (vide : toutes) qui passent le filtre. Mots du filtre, tous exigés :
    //   reg:rax          le registre change            mem  mem:r  mem:w  mem:ADRESSE   accès mémoire
    //   mem:code         lecture du code exécutable (programme qui vérifie son code : recherche d'int3, somme)
    //   addr:A  addr:A-B adresse de l'instruction      type:call|jmp|jcc|ret|<mnémonique>
    //   tout autre mot   texte cherché dans l'adresse, l'instruction, les registres modifiés ou la mémoire
    void setFilter(const QString& filter, const std::vector<bool>& slice)
    {
        struct Test {
            enum Kind { Text, Reg, Mem, Addr, Type } kind = Text;
            QString text;
            uint64_t CpuRegisters::*field = nullptr;
            uint64_t lo = 0, hi = 0;
            int mem = 0; // 0 : tout accès, 1 : lecture, 2 : écriture, 3 : adresse lo, 4 : lecture du code
        };
        std::vector<std::pair<uint64_t, uint64_t>> code; // zones exécutables, lues si mem:code est demandé
        auto inCode = [&](uint64_t a) {
            for (const auto& [lo, hi] : code)
                if (a >= lo && a < hi) return true;
            return false;
        };
        std::vector<Test> tests;
        for (const QString& word : filter.split(QLatin1Char(' '), Qt::SkipEmptyParts)) {
            Test t;
            t.text = word;
            const QString low = word.toLower();
            bool ok = false;
            if (low.startsWith(QLatin1String("reg:"))) {
                for (auto& def : kRegs)
                    if (low.mid(4) == QString::fromLatin1(def.n64).toLower() || (def.n32 && low.mid(4) == QString::fromLatin1(def.n32).toLower()))
                        t.field = def.field;
                if (t.field) t.kind = Test::Reg;
            } else if (low == QLatin1String("mem") || low.startsWith(QLatin1String("mem:"))) {
                const QString arg = low.mid(4);
                t.kind = Test::Mem;
                if (arg.isEmpty()) t.mem = 0;
                else if (arg == QLatin1String("r")) t.mem = 1;
                else if (arg == QLatin1String("w")) t.mem = 2;
                else if (arg == QLatin1String("code")) {
                    t.mem = 4;
                    if (code.empty())
                        for (const auto& r : proc_.regions())
                            if (r.executable) code.emplace_back(r.base, r.base + r.size);
                } else {
                    t.lo = arg.toULongLong(&ok, 16);
                    t.mem = 3;
                    if (!ok) t.kind = Test::Text;
                }
            } else if (low.startsWith(QLatin1String("addr:"))) {
                const QStringList range = low.mid(5).split(QLatin1Char('-'));
                t.lo = range.value(0).toULongLong(&ok, 16);
                t.hi = t.lo;
                bool ok2 = true;
                if (range.size() == 2) t.hi = range.at(1).toULongLong(&ok2, 16);
                if (ok && ok2 && range.size() <= 2) t.kind = Test::Addr;
            } else if (low.startsWith(QLatin1String("type:")) && low.size() > 5) {
                t.kind = Test::Type;
                t.text = low.mid(5);
            }
            tests.push_back(t);
        }
        auto matches = [&](size_t i) {
            const TraceEntry& e = log_[i];
            for (const Test& t : tests) {
                bool ok = false;
                switch (t.kind) {
                case Test::Reg: ok = i + 1 < log_.size() && e.regs.*t.field != log_[i + 1].regs.*t.field; break;
                case Test::Mem:
                    ok = e.memSize != 0 && (t.mem == 0 || (t.mem == 1 && !e.memWrite) || (t.mem == 2 && e.memWrite) ||
                                            (t.mem == 3 && t.lo >= e.memAddress && t.lo < e.memAddress + (e.memSpan ? e.memSpan : e.memSize)));
                    ok = ok || (e.mem2Size != 0 && ((t.mem == 1 && !e.mem2Write) || (t.mem == 2 && e.mem2Write) ||
                                                    (t.mem == 3 && t.lo >= e.mem2Address && t.lo < e.mem2Address + (e.mem2Span ? e.mem2Span : e.mem2Size))));
                    if (t.mem == 4)
                        ok = (e.memSize && !e.memWrite && inCode(e.memAddress)) || (e.mem2Size && !e.mem2Write && inCode(e.mem2Address));
                    break;
                case Test::Addr: ok = e.address >= t.lo && e.address <= t.hi; break;
                case Test::Type: {
                    const Decoded& d = decoded(e);
                    ok = t.text == QLatin1String("call") ? d.call
                         : t.text == QLatin1String("ret") ? d.ret
                         : t.text == QLatin1String("jcc") ? d.conditional
                         : t.text == QLatin1String("jmp") ? d.jump && !d.conditional
                                                          : d.mnemonic.startsWith(t.text, Qt::CaseInsensitive);
                    break;
                }
                case Test::Text:
                    for (int c = 1; c < 5 && !ok; ++c) ok = cell(i, c).contains(t.text, Qt::CaseInsensitive);
                    break;
                }
                if (!ok) return false;
            }
            return true;
        };
        beginResetModel();
        rows_.clear();
        for (size_t i = 0; i < log_.size(); ++i)
            if ((slice.empty() || slice[i]) && (tests.empty() || matches(i))) rows_.push_back(static_cast<uint32_t>(i));
        endResetModel();
    }

private:
    bool inModule(uint64_t address) const
    {
        auto it = inModule_.find(address);
        if (it != inModule_.end()) return it->second;
        return inModule_.emplace(address, proc_.moduleAt(address).has_value()).first->second;
    }
    Process& proc_;
    SymbolTable* symbols_;
    const std::vector<TraceEntry>& log_;
    bool is64_;
    std::vector<uint32_t> rows_; // indices des entrées affichées, croissants
    mutable std::unordered_map<uint64_t, Decoded> decoded_;
    mutable std::unordered_map<uint64_t, QString> where_;
    mutable std::unordered_map<uint64_t, bool> inModule_;
};

} // namespace

TraceDialog::TraceDialog(Process& proc, SymbolTable* symbols, std::vector<TraceEntry> log, QWidget* parent)
    : QDialog(parent), proc_(proc), log_(std::move(log))
{
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle(tr("Trace : %n instruction(s)", nullptr, static_cast<int>(log_.size())));
    resize(1000, 640);
    auto* lay = new QVBoxLayout(this);
    auto* bar = new QHBoxLayout;
    auto* filter = new QLineEdit;
    filter->setAccessibleName(tr("Filtre de la trace"));
    filter->setPlaceholderText(tr("Filtrer : texte, ou reg:rax  mem:w  mem:7FFD1000  addr:401000-401200  type:call"));
    filter->setToolTip(tr("Mots séparés par des espaces, tous exigés :\n"
                          "reg:rax — l'instruction modifie ce registre\n"
                          "mem, mem:r, mem:w, mem:ADRESSE — accès mémoire, en lecture, en écriture, à cette adresse\n"
                          "mem:code — lecture du code exécutable (programme qui vérifie son code)\n"
                          "addr:A ou addr:A-B — adresse de l'instruction (hexadécimal)\n"
                          "type:call, type:jmp, type:jcc, type:ret, type:xor… — type ou début du mnémonique\n"
                          "tout autre mot — texte cherché dans l'adresse, l'instruction, les registres ou la mémoire"));
    filter->setClearButtonEnabled(true);
    bar->addWidget(filter, 1);
    auto* shown = new QLabel;
    bar->addWidget(shown);
    auto* exportButton = new QPushButton(tr("Exporter en CSV…"));
    bar->addWidget(exportButton);
    lay->addLayout(bar);
    auto* tabs = new QTabWidget;
    auto* split = new QSplitter(Qt::Vertical);
    auto* model = new TraceModel(proc_, symbols, log_, this);
    table_ = new QTableView;
    table_->setAccessibleName(tr("Instructions tracées"));
    table_->setModel(model);
    table_->verticalHeader()->hide();
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setFont(monospaceFont());
    table_->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
    table_->verticalHeader()->setDefaultSectionSize(QFontMetrics(monospaceFont()).height() + 4);
    // Largeurs fixées : les ajuster au contenu ferait calculer toutes les lignes.
    const int ch = QFontMetrics(monospaceFont()).horizontalAdvance(QLatin1Char('0'));
    table_->setColumnWidth(0, ch * 9);
    table_->setColumnWidth(1, ch * 30);
    table_->setColumnWidth(2, ch * 44);
    table_->setColumnWidth(3, ch * 30);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setWordWrap(false);
    split->addWidget(table_);
    regs_ = new QPlainTextEdit;
    regs_->setAccessibleName(tr("Registres de l'instruction choisie"));
    regs_->setReadOnly(true);
    regs_->setFont(monospaceFont());
    split->addWidget(regs_);
    split->setSizes({420, 180});
    tabs->addTab(split, tr("Instructions"));
    auto* hot = makeTable({tr("Passages"), tr("Adresse"), tr("Instruction")});
    tabs->addTab(hot, tr("Adresses les plus exécutées"));
    lay->addWidget(tabs);

    // Adresses les plus exécutées : dans un flot de contrôle aplati ou une machine virtuelle, le répartiteur
    // et les gestionnaires ressortent en tête.
    std::unordered_map<uint64_t, std::pair<int, size_t>> counts; // adresse → (passages, première entrée)
    for (size_t i = 0; i < log_.size(); ++i) {
        auto [it, fresh] = counts.try_emplace(log_[i].address, 0, i);
        ++it->second.first;
    }
    std::vector<std::pair<uint64_t, std::pair<int, size_t>>> ranked(counts.begin(), counts.end());
    std::sort(ranked.begin(), ranked.end(), [](auto& a, auto& b) {
        return a.second.first != b.second.first ? a.second.first > b.second.first : a.first < b.first;
    });
    if (ranked.size() > 5000) ranked.resize(5000);
    hot->setRowCount(static_cast<int>(ranked.size()));
    for (int i = 0; i < static_cast<int>(ranked.size()); ++i) {
        const auto& r = ranked[static_cast<size_t>(i)];
        setCell(hot, i, 0, QString::number(r.second.first));
        setCell(hot, i, 1, model->where(r.first), Colors::Static);
        setCell(hot, i, 2, model->decoded(log_[r.second.second]).text);
        hot->item(i, 1)->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(r.first));
    }
    connect(hot, &QTableWidget::cellDoubleClicked, this, [this, hot](int r, int) {
        if (auto* item = hot->item(r, 1)) emit showDisassembly(item->data(Qt::UserRole).toULongLong());
    });
    // Lignes visibles : celles du suivi de données en cours, puis le filtre. L'entrée choisie le reste si elle
    // est encore affichée.
    auto applyFilter = [this, model, shown, filter] {
        const QModelIndex current = table_->currentIndex();
        const qint64 keep = current.isValid() ? static_cast<qint64>(model->logIndex(current.row())) : -1;
        QApplication::setOverrideCursor(Qt::WaitCursor);
        model->setFilter(filter->text(), slice_);
        QApplication::restoreOverrideCursor();
        shown->setText(filter->text().trimmed().isEmpty() && slice_.empty() ? QString() : tr("%1 sur %2").arg(model->rowCount()).arg(log_.size()));
        int row = keep >= 0 ? model->rowOf(static_cast<size_t>(keep)) : -1;
        if (row < 0 && model->rowCount() > 0) row = 0;
        if (row >= 0) {
            table_->selectRow(row);
            table_->scrollTo(model->index(row, 0), QAbstractItemView::PositionAtCenter);
        }
    };
    // Le filtre parcourt toute la trace : il attend la fin de la frappe.
    auto* debounce = new QTimer(this);
    debounce->setSingleShot(true);
    debounce->setInterval(250);
    connect(debounce, &QTimer::timeout, this, applyFilter);
    connect(filter, &QLineEdit::textChanged, debounce, qOverload<>(&QTimer::start));
    connect(filter, &QLineEdit::returnPressed, this, [debounce, applyFilter] {
        debounce->stop();
        applyFilter();
    });
    // Suivi de données : ne garde que les instructions liées à celle de la ligne choisie.
    const bool is64 = proc_.is64Bit();
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(table_, &QWidget::customContextMenuRequested, this, [this, model, applyFilter, is64](const QPoint& pos) {
        const int row = table_->rowAt(pos.y());
        QMenu menu(this);
        auto follow = [&](bool backward, bool throughAddresses, bool control = false) {
            const size_t seed = model->logIndex(row);
            table_->setCurrentIndex(model->index(row, 0));
            slice_.assign(log_.size(), false);
            for (size_t i : traceSlice(log_, seed, is64, backward, 0, 0, throughAddresses, control, &proc_)) slice_[i] = true;
            slice_[seed] = true;
            applyFilter();
        };
        if (row >= 0) {
            menu.addAction(tr("Suivre ce que cette instruction écrit"), this, [&] { follow(false, true); });
            menu.addAction(tr("Suivre ce qu'elle écrit, sans les indices de table"), this, [&] { follow(false, false); });
            menu.addAction(tr("Suivre ce qu'elle écrit, sauts conditionnels compris"), this, [&] { follow(false, true, true); })
                ->setToolTip(tr("Ajoute ce qu'un saut conditionnel qui dépend de la valeur fait exécuter (corps d'un if)."));
            menu.addAction(tr("Remonter à l'origine de ce qu'elle lit"), this, [&] { follow(true, false); });
            menu.addAction(tr("Remonter à l'origine, adresses comprises"), this, [&] { follow(true, true); });
            menu.addAction(tr("Remonter à l'origine, sauts conditionnels compris"), this, [&] { follow(true, false, true); })
                ->setToolTip(tr("Ajoute les sauts conditionnels qui ont décidé de son exécution, et ce dont dépend leur condition."));
        }
        if (!slice_.empty()) {
            menu.addSeparator();
            menu.addAction(tr("Afficher toute la trace"), this, [&] {
                if (row >= 0) table_->setCurrentIndex(model->index(row, 0));
                slice_.clear();
                applyFilter();
            });
        }
        if (!menu.isEmpty()) menu.exec(table_->viewport()->mapToGlobal(pos));
    });
    connect(exportButton, &QPushButton::clicked, this, [this, model] {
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
        for (int c = 0; c < model->columnCount(); ++c) head << model->headerData(c, Qt::Horizontal, Qt::DisplayRole).toString();
        out << head.join(';') << '\n';
        for (int r = 0; r < model->rowCount(); ++r) {
            QStringList cells;
            for (int c = 0; c < model->columnCount(); ++c) {
                QString t = model->cell(model->logIndex(r), c);
                if (t.contains(';') || t.contains('"')) t = '"' + t.replace('"', QStringLiteral("\"\"")) + '"';
                cells << t;
            }
            out << cells.join(';') << '\n';
        }
    });
    connect(table_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this, model](const QModelIndex& current) {
        if (!current.isValid()) return;
        const size_t i = model->logIndex(current.row());
        regs_->setPlainText(tr("Avant l'instruction %1 (thread %2) :\n\n").arg(i + 1).arg(log_[i].threadId) +
                            QString::fromStdString(log_[i].regs.toString(proc_.is64Bit())));
    });
    connect(table_, &QTableView::doubleClicked, this, [this, model](const QModelIndex& index) {
        if (index.isValid()) emit showDisassembly(log_[model->logIndex(index.row())].address);
    });
    if (!log_.empty()) table_->selectRow(0);
}
