// Repris de CheatMagic (licence MIT).
#include "datatools.h"

#include "expression.hpp"
#include "process.hpp"
#include "style.h"

#include <QDateTime>
#include <QApplication>
#include <QClipboard>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QSpinBox>
#include <QTableWidget>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <functional>

using namespace cm;

namespace {

enum Col { ColOffset, ColAddress, ColType, ColValue, ColChanges };
enum Role { RoleAddr = Qt::UserRole, RoleExpr, RoleType, RoleLen, RoleFilled, RoleOffset, RoleChangedAt, RoleChanges };
// Durée du surlignage d'un champ qui vient de changer.
constexpr qint64 ChangeHighlightMs = 1500;

int fieldSize(FieldType t, int strLen)
{
    switch (t) {
    case FieldType::Pointer:
    case FieldType::Int64:
    case FieldType::Double:
    case FieldType::Hex64: return 8;
    case FieldType::Int32:
    case FieldType::Float:
    case FieldType::Hex32: return 4;
    case FieldType::Int16: return 2;
    case FieldType::Byte: return 1;
    case FieldType::String: return strLen;
    }
    return 4;
}

QString fieldName(FieldType t)
{
    switch (t) {
    case FieldType::Pointer: return QObject::tr("Pointeur");
    case FieldType::Int64: return QObject::tr("8 octets");
    case FieldType::Int32: return QObject::tr("4 octets");
    case FieldType::Int16: return QObject::tr("2 octets");
    case FieldType::Byte: return QObject::tr("Octet");
    case FieldType::Float: return QObject::tr("Float");
    case FieldType::Double: return QObject::tr("Double");
    case FieldType::String: return QObject::tr("Texte");
    case FieldType::Hex32: return QObject::tr("4 octets (hexa)");
    case FieldType::Hex64: return QObject::tr("8 octets (hexa)");
    }
    return {};
}

ValueType tableType(FieldType t)
{
    switch (t) {
    case FieldType::Pointer:
    case FieldType::Int64:
    case FieldType::Hex64: return ValueType::Int64;
    case FieldType::Int16: return ValueType::Int16;
    case FieldType::Byte: return ValueType::Byte;
    case FieldType::Float: return ValueType::Float;
    case FieldType::Double: return ValueType::Double;
    case FieldType::String: return ValueType::String;
    default: return ValueType::Int32;
    }
}

// Pointeur plausible : tombe dans une région lisible du processus.
bool isPointer(const std::vector<MemoryRegion>& regions, uint64_t v)
{
    if (v < 0x10000) return false;
    auto it = std::upper_bound(regions.begin(), regions.end(), v, [](uint64_t a, const MemoryRegion& r) { return a < r.base; });
    if (it == regions.begin()) return false;
    --it;
    return v < it->end() && it->readable;
}

bool plausibleFloat(float f)
{
    if (!std::isfinite(f) || f == 0.0f) return false;
    const float a = std::fabs(f);
    if (a < 1e-4f || a > 1e7f) return false;
    // 1.5, 100.0, 0.25… : peu de chiffres significatifs, typique d'une valeur de jeu.
    const double scaled = static_cast<double>(a) * 1000.0;
    return std::fabs(scaled - std::round(scaled)) < 1e-3 * scaled || a >= 1.0f;
}

int printableRun(const uint8_t* p, size_t n)
{
    size_t i = 0;
    while (i < n && p[i] >= 0x20 && p[i] < 0x7F) ++i;
    return static_cast<int>(i);
}

// Champs devinés pour 'size' octets lus en 'data'.
struct Guess {
    int offset;
    FieldType type;
    int len;
};
std::vector<Guess> guessFields(const uint8_t* data, size_t size, bool is64, const std::vector<MemoryRegion>& regions)
{
    std::vector<Guess> out;
    size_t off = 0;
    const size_t ptr = is64 ? 8 : 4;
    while (off + 4 <= size) {
        // Texte : au moins 4 caractères imprimables, terminés par un zéro.
        const int run = printableRun(data + off, std::min<size_t>(size - off, 64));
        if (run >= 4 && (off + static_cast<size_t>(run) >= size || data[off + run] == 0)) {
            int len = run + 1;
            len = (len + 3) & ~3;
            len = static_cast<int>(std::min<size_t>(static_cast<size_t>(len), size - off));
            out.push_back({static_cast<int>(off), FieldType::String, len});
            off += static_cast<size_t>(len);
            continue;
        }
        if (off % ptr == 0 && off + ptr <= size) {
            uint64_t v = 0;
            std::memcpy(&v, data + off, ptr);
            if (isPointer(regions, v)) {
                out.push_back({static_cast<int>(off), FieldType::Pointer, static_cast<int>(ptr)});
                off += ptr;
                continue;
            }
            if (is64) {
                double d;
                std::memcpy(&d, data + off, 8);
                const double a = std::fabs(d);
                if (std::isfinite(d) && a > 1e-6 && a < 1e9 && (v >> 32) > 0x3E000000 && (v & 0xFFFFFFFF) == 0) {
                    out.push_back({static_cast<int>(off), FieldType::Double, 8});
                    off += 8;
                    continue;
                }
            }
        }
        float f;
        std::memcpy(&f, data + off, 4);
        int32_t i;
        std::memcpy(&i, data + off, 4);
        const bool smallInt = i > -100000 && i < 10000000;
        out.push_back({static_cast<int>(off), (!smallInt && plausibleFloat(f)) ? FieldType::Float
                                                   : smallInt                    ? FieldType::Int32
                                                                                 : FieldType::Hex32,
                       4});
        off += 4;
    }
    return out;
}

QString formatField(const Process& proc, FieldType t, const uint8_t* p, int len)
{
    switch (t) {
    case FieldType::Pointer: {
        uint64_t v = 0;
        std::memcpy(&v, p, static_cast<size_t>(len));
        QString s = QString::fromStdString(hexAddress(v));
        const std::string d = proc.describeAddress(v);
        if (d.find('+') != std::string::npos) s += QStringLiteral("  (%1)").arg(QString::fromStdString(d));
        return s;
    }
    case FieldType::Int64: {
        int64_t v;
        std::memcpy(&v, p, 8);
        return QString::number(v);
    }
    case FieldType::Int32: {
        int32_t v;
        std::memcpy(&v, p, 4);
        return QString::number(v);
    }
    case FieldType::Int16: {
        int16_t v;
        std::memcpy(&v, p, 2);
        return QString::number(v);
    }
    case FieldType::Byte: return QString::number(p[0]);
    case FieldType::Float: {
        float v;
        std::memcpy(&v, p, 4);
        return QString::number(static_cast<double>(v), 'g', 8);
    }
    case FieldType::Double: {
        double v;
        std::memcpy(&v, p, 8);
        return QString::number(v, 'g', 12);
    }
    case FieldType::String: {
        const int n = static_cast<int>(strnlen(reinterpret_cast<const char*>(p), static_cast<size_t>(len)));
        return QStringLiteral("\"%1\"").arg(QString::fromUtf8(reinterpret_cast<const char*>(p), n));
    }
    case FieldType::Hex32: {
        uint32_t v;
        std::memcpy(&v, p, 4);
        return QStringLiteral("%1").arg(v, 8, 16, QChar('0')).toUpper();
    }
    case FieldType::Hex64: {
        uint64_t v;
        std::memcpy(&v, p, 8);
        return QStringLiteral("%1").arg(v, 16, 16, QChar('0')).toUpper();
    }
    }
    return {};
}

// Cellule triée sur une valeur numérique (UserRole) plutôt que sur son texte.
class NumItem : public QTableWidgetItem {
public:
    NumItem(const QString& text, qulonglong v) : QTableWidgetItem(text) { setData(Qt::UserRole, QVariant::fromValue(v)); }
    bool operator<(const QTableWidgetItem& o) const override
    {
        return data(Qt::UserRole).toULongLong() < o.data(Qt::UserRole).toULongLong();
    }
};

} // namespace

// ====================================================================== StructureDialog

StructureDialog::StructureDialog(Process& proc, const QString& expression, QWidget* parent)
    : QDialog(parent), proc_(proc)
{
    setWindowTitle(tr("Dissection de structures"));
    setAttribute(Qt::WA_DeleteOnClose);
    resize(860, 640);
    auto* lay = new QVBoxLayout(this);
    auto* top = new QHBoxLayout;
    top->addWidget(new QLabel(tr("Adresse :")));
    address_ = new QLineEdit(expression);
    address_->setPlaceholderText(tr("Adresse ou expression : [game.exe+1F00], 55D0A2C34060…"));
    top->addWidget(address_, 1);
    top->addWidget(new QLabel(tr("Taille :")));
    size_ = new QSpinBox;
    size_->setRange(8, 0x4000);
    size_->setSingleStep(0x40);
    size_->setDisplayIntegerBase(16);
    size_->setPrefix("0x");
    size_->setValue(0x100);
    top->addWidget(size_);
    auto* go = new QPushButton(tr("Disséquer"));
    go->setDefault(true);
    top->addWidget(go);
    lay->addLayout(top);
    tree_ = new QTreeWidget;
    tree_->setAccessibleName(tr("Champs de la structure"));
    tree_->setHeaderLabels({tr("Décalage"), tr("Adresse"), tr("Type"), tr("Valeur"), tr("Changements")});
    tree_->setUniformRowHeights(true);
    tree_->setContextMenuPolicy(Qt::CustomContextMenu);
    tree_->setFont(monospaceFont());
    tree_->setColumnWidth(ColOffset, 150);
    tree_->setColumnWidth(ColAddress, 150);
    tree_->setColumnWidth(ColType, 150);
    tree_->header()->setStretchLastSection(true);
    lay->addWidget(tree_, 1);
    auto* hint = new QLabel(tr("Types devinés : pointeurs (dépliables), entiers, flottants, textes. Clic droit : changer le "
                               "type, ajouter à la table (avec le chemin de pointeurs), afficher en mémoire. "
                               "Double-clic : modifier la valeur. En rouge : valeur qui vient de changer."));
    hint->setWordWrap(true);
    hint->setStyleSheet("color: #9ca3af");
    lay->addWidget(hint);

    connect(go, &QPushButton::clicked, this, &StructureDialog::rebuild);
    connect(address_, &QLineEdit::returnPressed, this, &StructureDialog::rebuild);
    connect(tree_, &QTreeWidget::customContextMenuRequested, this, &StructureDialog::contextMenu);
    connect(tree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* it, int col) {
        if (col == ColValue) editValue(it);
    });
    connect(tree_, &QTreeWidget::itemExpanded, this, [this](QTreeWidgetItem* it) {
        if (it->data(0, RoleFilled).toBool()) return;
        it->setData(0, RoleFilled, true);
        delete it->takeChild(0); // élément d'attente
        uint64_t target = 0;
        proc_.read(it->data(0, RoleAddr).toULongLong(), &target, proc_.pointerSize());
        populate(it, target, QStringLiteral("[%1]").arg(it->data(0, RoleExpr).toString()), 0);
    });
    timer_ = new QTimer(this);
    connect(timer_, &QTimer::timeout, this, &StructureDialog::refreshValues);
    timer_->start(250);
    if (!expression.isEmpty()) rebuild();
}

void StructureDialog::setExpression(const QString& expression)
{
    address_->setText(expression);
    rebuild();
}

void StructureDialog::rebuild()
{
    tree_->clear();
    std::string err;
    const QString expr = address_->text().trimmed();
    auto base = evaluateAddress(&proc_, expr.toStdString(), &err);
    if (!base) {
        if (!expr.isEmpty()) QMessageBox::warning(this, windowTitle(), QString::fromStdString(err));
        return;
    }
    populate(nullptr, *base, expr, 0);
}

void StructureDialog::populate(QTreeWidgetItem* parent, uint64_t base, const QString& baseExpr, int depth)
{
    const size_t size = parent ? 0x100 : static_cast<size_t>(size_->value());
    std::vector<uint8_t> data(size);
    const size_t got = proc_.read(base, data.data(), size);
    if (got == 0) {
        auto* it = new QTreeWidgetItem({tr("(illisible)")});
        if (parent) parent->addChild(it);
        else tree_->addTopLevelItem(it);
        return;
    }
    data.resize(got);
    auto regions = proc_.regions();
    std::sort(regions.begin(), regions.end(), [](auto& a, auto& b) { return a.base < b.base; });
    for (const auto& g : guessFields(data.data(), data.size(), proc_.is64Bit(), regions)) {
        auto* it = new QTreeWidgetItem;
        const QString fieldExpr = g.offset ? QStringLiteral("%1+%2").arg(baseExpr, QString::number(g.offset, 16).toUpper()) : baseExpr;
        FieldType t = g.type;
        int len = g.len;
        if (auto o = overrides_.find(fieldExpr); o != overrides_.end()) {
            t = static_cast<FieldType>(*o);
            if (t != FieldType::String) len = fieldSize(t, len);
        }
        it->setText(ColOffset, QStringLiteral("%1%2").arg(QString(depth * 2, ' ')).arg(QString::number(g.offset, 16).toUpper().rightJustified(4, '0')));
        it->setData(0, RoleAddr, QVariant::fromValue<qulonglong>(base + static_cast<uint64_t>(g.offset)));
        it->setData(0, RoleExpr, fieldExpr);
        it->setData(0, RoleType, static_cast<int>(t));
        it->setData(0, RoleLen, len);
        it->setData(0, RoleOffset, g.offset);
        it->setText(ColAddress, QString::fromStdString(hexAddress(base + static_cast<uint64_t>(g.offset))));
        it->setText(ColType, fieldName(t));
        it->setToolTip(ColOffset, fieldExpr);
        if (t == FieldType::Pointer) {
            it->addChild(new QTreeWidgetItem({tr("…")}));
            it->setForeground(ColType, Colors::Call);
        } else if (t == FieldType::Float || t == FieldType::Double) {
            it->setForeground(ColType, Colors::Static);
        } else if (t == FieldType::String) {
            it->setForeground(ColType, Colors::Jump);
        }
        if (parent) parent->addChild(it);
        else tree_->addTopLevelItem(it);
        refreshItem(it);
    }
}

void StructureDialog::refreshItem(QTreeWidgetItem* it)
{
    if (!it->data(0, RoleExpr).isValid()) return;
    const auto t = static_cast<FieldType>(it->data(0, RoleType).toInt());
    const int len = std::max(1, it->data(0, RoleLen).toInt());
    std::vector<uint8_t> buf(static_cast<size_t>(len));
    if (proc_.read(it->data(0, RoleAddr).toULongLong(), buf.data(), buf.size()) != buf.size()) {
        it->setText(ColValue, tr("??"));
        return;
    }
    const QString v = formatField(proc_, t, buf.data(), len);
    const QString old = it->text(ColValue);
    // Un champ qui change reste surligné un moment, et ses changements sont comptés : on repère d'un
    // coup d'œil les compteurs, minuteurs et états de la structure.
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (!old.isEmpty() && old != v && old != tr("??")) {
        it->setData(0, RoleChangedAt, now);
        const int n = it->data(0, RoleChanges).toInt() + 1;
        it->setData(0, RoleChanges, n);
        it->setText(ColChanges, QString::number(n));
    }
    const qint64 at = it->data(0, RoleChangedAt).toLongLong();
    const bool recent = at && now - at < ChangeHighlightMs;
    const QColor tint(Colors::Changed.red(), Colors::Changed.green(), Colors::Changed.blue(), recent ? 50 : 0);
    for (int c : {ColOffset, ColValue, ColChanges}) it->setBackground(c, recent ? QBrush(tint) : QBrush());
    it->setForeground(ColValue, recent ? QBrush(Colors::Changed) : QBrush());
    it->setText(ColValue, v);
}

void StructureDialog::refreshValues()
{
    if (!isVisible() || !proc_.isOpen()) return;
    std::function<void(QTreeWidgetItem*)> walk = [&](QTreeWidgetItem* it) {
        refreshItem(it);
        if (it->isExpanded())
            for (int i = 0; i < it->childCount(); ++i) walk(it->child(i));
    };
    for (int i = 0; i < tree_->topLevelItemCount(); ++i) walk(tree_->topLevelItem(i));
}

void StructureDialog::editValue(QTreeWidgetItem* it)
{
    if (!it || !it->data(0, RoleExpr).isValid()) return;
    const auto t = static_cast<FieldType>(it->data(0, RoleType).toInt());
    bool ok = false;
    const QString cur = it->text(ColValue);
    const QString txt = QInputDialog::getText(this, tr("Modifier la valeur"), tr("Nouvelle valeur (%1) :").arg(fieldName(t)),
                                              QLineEdit::Normal, t == FieldType::String ? cur.mid(1, cur.size() - 2) : cur.section(' ', 0, 0), &ok);
    if (!ok) return;
    const uint64_t a = it->data(0, RoleAddr).toULongLong();
    std::vector<uint8_t> bytes;
    auto put = [&](auto v) {
        bytes.resize(sizeof v);
        std::memcpy(bytes.data(), &v, sizeof v);
    };
    const std::string s = txt.trimmed().toStdString();
    bool good = true;
    switch (t) {
    case FieldType::Float:
        if (auto d = parseDouble(s)) put(static_cast<float>(*d)); else good = false;
        break;
    case FieldType::Double:
        if (auto d = parseDouble(s)) put(*d); else good = false;
        break;
    case FieldType::String:
        bytes.assign(s.begin(), s.end());
        bytes.push_back(0);
        break;
    default: {
        const bool hex = t == FieldType::Pointer || t == FieldType::Hex32 || t == FieldType::Hex64;
        auto v = parseInt(s, hex);
        if (!v) {
            good = false;
            break;
        }
        const int n = fieldSize(t, 4);
        bytes.resize(static_cast<size_t>(n));
        std::memcpy(bytes.data(), &*v, static_cast<size_t>(n));
    }
    }
    if (!good || !proc_.write(a, bytes)) {
        QMessageBox::warning(this, tr("Modifier la valeur"), tr("Valeur invalide ou écriture refusée."));
        return;
    }
    refreshItem(it);
}

void StructureDialog::contextMenu(const QPoint& pos)
{
    auto* it = tree_->itemAt(pos);
    if (!it || !it->data(0, RoleExpr).isValid()) return;
    const uint64_t a = it->data(0, RoleAddr).toULongLong();
    const QString expr = it->data(0, RoleExpr).toString();
    const auto t = static_cast<FieldType>(it->data(0, RoleType).toInt());
    QMenu m(this);
    m.addAction(tr("Ajouter à la table"), this, [this, it, expr, t] {
        emit addToTable(tr("Champ %1").arg(it->text(ColOffset).trimmed()), expr, tableType(t),
                        t == FieldType::String ? it->data(0, RoleLen).toInt() : 0);
    });
    m.addAction(tr("Copier l'expression (%1)").arg(expr), this, [expr] { QApplication::clipboard()->setText(expr); });
    m.addAction(tr("Copier l'adresse"), this, [a] { QApplication::clipboard()->setText(QString::fromStdString(hexAddress(a))); });
    m.addSeparator();
    m.addAction(tr("Afficher dans l'éditeur hexa"), this, [this, a] { emit showInHex(a); });
    if (t == FieldType::Pointer) {
        uint64_t target = 0;
        proc_.read(a, &target, proc_.pointerSize());
        m.addAction(tr("Afficher la cible dans le désassembleur"), this, [this, target] { emit showInDisassembler(target); });
        m.addAction(tr("Disséquer la cible dans cette fenêtre"), this,
                    [this, expr] { setExpression(QStringLiteral("[%1]").arg(expr)); });
    }
    m.addAction(tr("Modifier la valeur…"), this, [this, it] { editValue(it); });
    auto* types = m.addMenu(tr("Type"));
    for (auto nt : {FieldType::Pointer, FieldType::Int64, FieldType::Int32, FieldType::Int16, FieldType::Byte,
                    FieldType::Float, FieldType::Double, FieldType::String, FieldType::Hex32, FieldType::Hex64}) {
        auto* act = types->addAction(fieldName(nt), this, [this, expr, nt, it] {
            overrides_[expr] = static_cast<int>(nt);
            // Rebâtit le niveau concerné pour décaler les champs suivants.
            if (auto* parent = it->parent()) {
                const bool wasExpanded = parent->isExpanded();
                qDeleteAll(parent->takeChildren());
                parent->setData(0, RoleFilled, false);
                parent->addChild(new QTreeWidgetItem({tr("…")}));
                parent->setExpanded(false);
                if (wasExpanded) parent->setExpanded(true);
            } else {
                rebuild();
            }
        });
        act->setCheckable(true);
        act->setChecked(nt == t);
    }
    m.exec(tree_->viewport()->mapToGlobal(pos));
}

// ====================================================================== RegionsDialog

RegionsDialog::RegionsDialog(Process& proc, QWidget* parent) : QDialog(parent), proc_(proc)
{
    setWindowTitle(tr("Régions mémoire"));
    setAttribute(Qt::WA_DeleteOnClose);
    resize(980, 620);
    auto* lay = new QVBoxLayout(this);
    auto* top = new QHBoxLayout;
    filter_ = new QLineEdit;
    filter_->setPlaceholderText(tr("Filtrer : fichier, protection (rw, x…), adresse…"));
    filter_->setClearButtonEnabled(true);
    top->addWidget(filter_, 1);
    auto* refreshBtn = new QPushButton(tr("Rafraîchir"));
    top->addWidget(refreshBtn);
    lay->addLayout(top);
    table_ = new QTableWidget(0, 6);
    table_->setHorizontalHeaderLabels({tr("Début"), tr("Fin"), tr("Taille"), tr("Protection"), tr("Type"), tr("Fichier")});
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->verticalHeader()->hide();
    table_->verticalHeader()->setDefaultSectionSize(20);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setFont(monospaceFont());
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    table_->setSortingEnabled(true);
    lay->addWidget(table_, 1);
    connect(refreshBtn, &QPushButton::clicked, this, &RegionsDialog::refresh);
    connect(filter_, &QLineEdit::textChanged, this, &RegionsDialog::applyFilter);
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        const uint64_t a = table_->item(row, 0)->data(Qt::UserRole).toULongLong();
        if (table_->item(row, 3)->text().contains('x')) emit showInDisassembler(a);
        else emit showInHex(a);
    });
    connect(table_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        auto* it = table_->itemAt(pos);
        if (!it) return;
        const uint64_t a = table_->item(it->row(), 0)->data(Qt::UserRole).toULongLong();
        QMenu m(this);
        m.addAction(tr("Afficher dans l'éditeur hexa"), this, [this, a] { emit showInHex(a); });
        m.addAction(tr("Afficher dans le désassembleur"), this, [this, a] { emit showInDisassembler(a); });
        m.addAction(tr("Disséquer comme une structure"), this, [this, a] { emit dissect(a); });
        m.addAction(tr("Copier l'adresse"), this, [a] { QApplication::clipboard()->setText(QString::fromStdString(hexAddress(a))); });
        m.exec(table_->viewport()->mapToGlobal(pos));
    });
    refresh();
}

void RegionsDialog::refresh()
{
    table_->setSortingEnabled(false);
    table_->setRowCount(0);
    uint64_t total = 0;
    for (const auto& r : proc_.regions()) {
        const int row = table_->rowCount();
        table_->insertRow(row);
        table_->setItem(row, 0, new NumItem(QString::fromStdString(hexAddress(r.base)), r.base));
        table_->setItem(row, 1, new NumItem(QString::fromStdString(hexAddress(r.end())), r.end()));
        table_->setItem(row, 2, new NumItem(QLocale().formattedDataSize(static_cast<qint64>(r.size), 1,
                                                                        QLocale::DataSizeTraditionalFormat), r.size));
        const QString prot = QStringLiteral("%1%2%3").arg(r.readable ? 'r' : '-').arg(r.writable ? 'w' : '-').arg(r.executable ? 'x' : '-');
        auto* p = new QTableWidgetItem(prot);
        if (r.executable) p->setForeground(Colors::Call);
        else if (r.writable) p->setForeground(Colors::Static);
        table_->setItem(row, 3, p);
        table_->setItem(row, 4, new QTableWidgetItem(r.image ? tr("Image") : r.shared ? tr("Partagée") : tr("Privée")));
        table_->setItem(row, 5, new QTableWidgetItem(QString::fromStdString(r.file)));
        total += r.size;
    }
    table_->setSortingEnabled(true);
    table_->sortItems(0, Qt::AscendingOrder);
    table_->resizeColumnsToContents();
    setWindowTitle(tr("Régions mémoire — %n région(s)", nullptr, table_->rowCount()) + QStringLiteral(", ") +
                   QLocale().formattedDataSize(static_cast<qint64>(total), 1, QLocale::DataSizeTraditionalFormat));
    applyFilter();
}

void RegionsDialog::applyFilter()
{
    const QString f = filter_->text().trimmed();
    for (int r = 0; r < table_->rowCount(); ++r) {
        bool show = f.isEmpty();
        for (int c = 0; !show && c < table_->columnCount(); ++c)
            if (table_->item(r, c) && table_->item(r, c)->text().contains(f, Qt::CaseInsensitive)) show = true;
        table_->setRowHidden(r, !show);
    }
}
