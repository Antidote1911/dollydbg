// Désassembleur.
#include "i18n.hpp"
#include "disasmview.h"

#include "accessibility.h"

#include "analysis.hpp"
#include "cheattable.h"
#include "debugger.hpp"
#include "disasmtools.h"
#include "expression.hpp"
#include "icons.h"
#include "patchdialog.h"
#include "process.hpp"
#include "scripteditor.h"
#include "style.h"
#include "symbols.hpp"
#include "valuepreview.h"

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QDateTime>
#include <QInputDialog>
#include <QKeyEvent>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QHelpEvent>
#include <QPainter>
#include <QToolTip>
#include <QPolygon>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollBar>
#include <QTimer>

#include <algorithm>
#include <set>
#include <functional>

using namespace cm;

namespace {
constexpr int kBytesPerRow = 16;
constexpr int kMid = 500;

void setupScrollBar(QAbstractScrollArea* area, const std::function<void(int)>& scroll)
{
    auto* sb = area->verticalScrollBar();
    sb->setRange(0, 2 * kMid);
    sb->setValue(kMid);
    sb->setSingleStep(1);
    sb->setPageStep(20);
    QObject::connect(sb, &QScrollBar::valueChanged, area, [sb, scroll](int v) {
        if (v == kMid) return;
        int delta = v - kMid;
        QSignalBlocker b(sb);
        sb->setValue(kMid);
        scroll(delta);
    });
}

QString addrText(const Process& proc, uint64_t a)
{
    return QString::fromStdString(hexAddress(a)).rightJustified(proc.addressDigits(), '0');
}
} // namespace

namespace {
constexpr int kMaxLanes = 6;
// Numéros croissants, suites abrégées : « 0-3, 7 ».
QString ranges(const std::vector<int>& numbers)
{
    QStringList parts;
    for (size_t i = 0; i < numbers.size();) {
        size_t k = i;
        while (k + 1 < numbers.size() && numbers[k + 1] == numbers[k] + 1) ++k;
        parts << (k == i ? QString::number(numbers[i]) : QStringLiteral("%1-%2").arg(numbers[i]).arg(numbers[k]));
        i = k + 1;
    }
    return parts.join(QStringLiteral(", "));
}
// Mots (lettres et chiffres) d'un texte d'opérandes, avec leur position.
template <class F> void forEachWord(const std::string& s, F&& f)
{
    size_t i = 0;
    while (i < s.size()) {
        if (!std::isalnum(static_cast<unsigned char>(s[i]))) {
            ++i;
            continue;
        }
        size_t k = i;
        while (k < s.size() && std::isalnum(static_cast<unsigned char>(s[k]))) ++k;
        f(std::string_view(s).substr(i, k - i), i);
        i = k;
    }
}
} // namespace

DisasmView::DisasmView(Process& proc, SymbolTable* symbols, QWidget* parent)
    : QAbstractScrollArea(parent), proc_(proc), symbols_(symbols)
{
    setFont(monospaceFont());
    setFocusPolicy(Qt::StrongFocus);
    setupScrollBar(this, [this](int d) { scrollLines(d); });
    connect(this, &DisasmView::selectionChanged, this, [this](uint64_t address) {
        QString text;
        if (proc_.isOpen() && address) {
            text = QStringLiteral("0x%1").arg(address, 0, 16);
            if (const auto i = disassembleOne(proc_, address))
                text += QStringLiteral("  ") + QString::fromStdString(i->mnemonic + " " + i->operands).trimmed();
        }
        accessibility::describeSelection(this, text);
    });
    auto* t = new QTimer(this);
    connect(t, &QTimer::timeout, viewport(), qOverload<>(&QWidget::update));
    t->start(1000);
}

DisasmView::~DisasmView() = default;

void DisasmView::keepPlace()
{
    if (!sel_ && !top_) return;
    const Place now{top_, sel_};
    const bool same = place_ >= 0 && (places_[static_cast<size_t>(place_)].address == sel_
                                      || std::any_of(lines_.begin(), lines_.end(), [&](const Instruction& i) {
                                             return i.address == places_[static_cast<size_t>(place_)].address;
                                         }));
    if (same) {
        places_[static_cast<size_t>(place_)] = now;
        return;
    }
    // Arrivé ici sans navigation (arrêt du programme, défilement) : c'est un endroit de plus.
    places_.insert(places_.begin() + ++place_, now);
}

void DisasmView::navigateTo(uint64_t address)
{
    constexpr size_t kMaxPlaces = 30;
    keepPlace();
    const bool here = place_ >= 0 && places_[static_cast<size_t>(place_)].address == address;
    setAddress(address);
    if (!here) {
        places_.resize(static_cast<size_t>(place_ + 1));
        places_.push_back({top_, sel_});
        if (places_.size() > kMaxPlaces) places_.erase(places_.begin());
        place_ = static_cast<int>(places_.size()) - 1;
    }
    emit placesChanged();
}

void DisasmView::showPlace(int index)
{
    if (index < 0 || index >= static_cast<int>(places_.size())) return;
    place_ = index;
    top_ = places_[static_cast<size_t>(index)].top;
    select(places_[static_cast<size_t>(index)].address);
    emit placesChanged();
}

void DisasmView::back()
{
    keepPlace();
    showPlace(place_ - 1);
}

void DisasmView::forward()
{
    keepPlace();
    showPlace(place_ + 1);
}

void DisasmView::forgetPlaces()
{
    places_.clear();
    place_ = -1;
    emit placesChanged();
}

void DisasmView::setTable(CheatTableModel* table)
{
    table_ = table;
    if (table_) connect(table_, &CheatTableModel::notesChanged, viewport(), qOverload<>(&QWidget::update));
}

void DisasmView::setLastRegisters(uint64_t ip, const CpuRegisters& regs)
{
    lastRegs_[ip] = regs;
    viewport()->update();
}

int DisasmView::visibleRows() const { return std::max(1, viewport()->height() / std::max(1, lineH_)); }

void DisasmView::setAddress(uint64_t address)
{
    top_ = address;
    sel_ = address;
    // Recule de quelques instructions pour donner du contexte.
    for (int i = 0; i < 4; ++i)
        if (auto prev = previousInstruction(proc_, top_)) top_ = prev->address;
    viewport()->update();
    emit selectionChanged(sel_);
}

void DisasmView::select(uint64_t address)
{
    sel_ = address;
    viewport()->update();
    emit selectionChanged(sel_);
}

void DisasmView::reveal(uint64_t address)
{
    const int rows = visibleRows();
    for (int i = 0; i < static_cast<int>(lines_.size()) && i < rows - 1; ++i)
        if (lines_[static_cast<size_t>(i)].address == address) {
            select(address);
            return;
        }
    setAddress(address);
}

void DisasmView::follow(uint64_t target) { navigateTo(target); }

void DisasmView::scrollLines(int n)
{
    auto readable = [this](uint64_t a) {
        uint8_t b;
        return proc_.read(a, &b, 1) == 1;
    };
    for (int i = 0; i < n; ++i) {
        if (auto ins = disassembleOne(proc_, top_)) {
            top_ += ins->bytes.size();
            continue;
        }
        // Mémoire illisible : saute au début de la zone lisible suivante, s'il y en a une.
        std::optional<uint64_t> next;
        for (auto& r : proc_.regions())
            if (r.readable && r.base > top_ && (!next || r.base < *next)) next = r.base;
        if (next) top_ = *next;
        break;
    }
    for (int i = 0; i > n; --i) {
        if (auto prev = previousInstruction(proc_, top_)) top_ = prev->address;
        else if (top_ > 0 && readable(top_ - 1)) top_ -= 1;
        else break; // début d'une zone lisible : on ne remonte pas dans le vide
    }
    viewport()->update();
}

std::optional<uint64_t> DisasmView::branchTarget(const Instruction& i) const
{
    if (i.target) return i.target;
    if (!(i.mnemonic.rfind('j', 0) == 0 || i.mnemonic.rfind("call", 0) == 0 || i.mnemonic.rfind("loop", 0) == 0))
        return std::nullopt;
    auto v = parseInt(i.operands, true);
    if (!v) return std::nullopt;
    return static_cast<uint64_t>(*v);
}

std::shared_ptr<const ModuleAnalysis> DisasmView::analysisAt(uint64_t address) const
{
    return analysis_ ? analysis_(address) : nullptr;
}

QString DisasmView::functionName(uint64_t address) const
{
    if (auto s = symbols_->lookup(address)) return QString::fromStdString(s->name);
    if (auto a = analysisAt(address))
        if (auto f = a->functionAt(address)) return QString::fromStdString(f->displayName());
    return {};
}

QString DisasmView::addressLabel(uint64_t address, bool* functionStart) const
{
    *functionStart = false;
    if (auto s = symbols_->lookup(address)) {
        *functionStart = s->offset == 0;
        QString name = QString::fromStdString(s->shortName);
        return s->offset ? QStringLiteral("%1+%2").arg(name, QString::number(s->offset, 16).toUpper()) : name;
    }
    // Fonction sans symbole trouvée par l'analyse : sub_XXXX, ou le nom qu'elle lui donne (main, EntryPoint, import@plt).
    if (auto a = analysisAt(address))
        if (auto f = a->functionAt(address)) {
            *functionStart = address == f->start;
            const QString name = QString::fromStdString(f->displayName());
            return address > f->start ? QStringLiteral("%1+%2").arg(name, QString::number(address - f->start, 16).toUpper()) : name;
        }
    if (proc_.moduleAt(address)) return QString::fromStdString(proc_.describeAddress(address));
    return addrText(proc_, address);
}

QString DisasmView::targetName(uint64_t target) const
{
    // Souche PLT (« jmp [rip+X] », parfois précédé d'endbr64) vers une entrée GOT nommée : elle passe
    // avant le symbole le plus proche, qui serait _init ou .plt sans taille.
    uint64_t at = target;
    for (int i = 0; i < 2; ++i) {
        auto stub = disassembleOne(proc_, at);
        if (!stub) break;
        if (stub->isJump) {
            if (auto slot = stub->fixedAddress(proc_.codeIs64(target)))
                if (auto name = symbols_->importAt(*slot)) return QString::fromStdString(*name) + QStringLiteral("@plt");
            break;
        }
        if (stub->mnemonic != "endbr64" && stub->mnemonic != "endbr32" && stub->mnemonic != "bnd") break;
        at = stub->end();
    }
    if (auto s = symbols_->lookup(target)) {
        QString name = QString::fromStdString(s->shortName);
        return s->offset ? QStringLiteral("%1+%2").arg(name, QString::number(s->offset, 16).toUpper()) : name;
    }
    if (auto a = analysisAt(target))
        if (auto f = a->functionAt(target); f && f->start == target) return QString::fromStdString(f->displayName());
    return {};
}

QString DisasmView::autoComment(const Instruction& ins) const
{
    QStringList parts;
    if (source_)
        if (QString src = source_(ins.address); !src.isEmpty()) parts << src;
    auto an = analysisAt(ins.address);
    // Cas de switch qui mènent ici, et table de sauts de ce jmp.
    if (an) {
        // Une même table sert parfois à plusieurs sauts : les numéros sont regroupés.
        std::set<int> cases;
        for (auto& [jump, list] : an->casesAt(ins.address)) cases.insert(list.begin(), list.end());
        if (!cases.empty()) {
            QStringList n;
            for (int c : cases) n << QString::number(c);
            parts << tr("cas %1").arg(n.join(QStringLiteral(", ")));
        }
        if (auto t = an->jumpTableAt(ins.address))
            parts << tr("switch : %n cas", nullptr, static_cast<int>(t->targets.size()));
    }
    if (ins.target && (ins.isCall || ins.isJump)) {
        // Appel ou saut direct : nom de la destination (les sauts internes à la fonction sont tus).
        QString name = targetName(*ins.target);
        auto here = symbols_->lookup(ins.address), there = symbols_->lookup(*ins.target);
        const bool sameFunction = here && there && here->start == there->start;
        bool named = false; // déjà écrit à la place de l'adresse
        operandText(ins, &named);
        if (!named && !name.isEmpty() && (ins.isCall || !sameFunction)) parts << QStringLiteral("→ ") + name;
    }
    if (auto t = ins.fixedAddress(proc_.codeIs64(ins.address))) {
        if (auto imp = symbols_->importAt(*t); imp && (ins.isCall || ins.isJump)) {
            parts << QStringLiteral("→ ") + QString::fromStdString(*imp);
        } else {
            const FoundString* str = an && ins.mnemonic == "lea" ? an->stringAt(*t) : nullptr;
            QString v = str ? QStringLiteral("\"%1\"").arg(QString::fromUtf8(str->text.data(), static_cast<qsizetype>(str->text.size()))
                                                               .left(80)
                                                               .replace('\n', QStringLiteral("\\n")))
                            : memoryValueText(proc_, symbols_, *t, ins);
            // Variable globale (expected), fonction (lea de main) : son nom ; sinon module+décalage.
            std::string name = symbolicName(symbols_, analysisAt(*t).get(), *t);
            QString where = QString::fromStdString(name.empty() ? proc_.describeAddress(*t) : name);
            parts << (v.isEmpty() ? where : QStringLiteral("[%1] = %2").arg(where, v));
        }
    } else if (ins.mem.present) {
        auto it = lastRegs_.find(ins.address);
        if (it != lastRegs_.end())
            if (auto ea = effectiveAddress(ins, it->second, proc_.codeIs64(ins.address))) {
                QString v = memoryValueText(proc_, symbols_, *ea, ins);
                QString where = QString::fromStdString(proc_.describeAddress(*ea));
                parts << (v.isEmpty() ? QStringLiteral("[%1]").arg(where) : QStringLiteral("[%1] = %2").arg(where, v));
            }
    }
    // Constante faite de caractères imprimables : morceau de texte (« OpenSesa »), dans l'ordre de la mémoire.
    const auto ascii = immediateAscii(ins);
    if (ascii) parts << QStringLiteral("\"%1\"").arg(QString::fromStdString(*ascii));
    // Constante qui ressemble à un flottant (mov dword ptr [x], 0x40200000 → 2.5).
    if (!ascii && ins.imm && (ins.immOperandSize == 4 || ins.immOperandSize == 8) && ins.immSize >= 4)
        if (auto f = plausibleFloat(static_cast<uint64_t>(*ins.imm), ins.immOperandSize))
            parts << QStringLiteral("%1 = %2%3").arg(QString::number(static_cast<uint64_t>(*ins.imm) & (ins.immOperandSize == 4 ? 0xFFFFFFFFull : ~0ull), 16).toUpper(),
                                                     QString::fromStdString(*f), ins.immOperandSize == 4 ? QStringLiteral("f") : QString());
    // Constante d'un algorithme connu (base FNV-1a, polynôme CRC32…).
    if (an)
        if (const KnownConstant* c = an->constantAt(ins.address)) parts << QString::fromUtf8(T(c->name.c_str()));
    if (an)
        if (const cm::DataTable* t = an->dataTableUsedBy(ins.address))
            parts << tr("table %1 : %2 × %3 o").arg(QString::fromStdString(proc_.describeAddress(t->address))).arg(t->count).arg(t->elementSize);
    // Références vers cette instruction (sauts, appels, cas) : point d'arrivée visible.
    if (an)
        if (size_t n = an->refCount(ins.address)) parts << tr("← %n réf.", nullptr, static_cast<int>(n));
    return parts.join(QStringLiteral("   "));
}

QString DisasmView::operandText(const Instruction& ins, bool* named) const
{
    const QString raw = QString::fromStdString(ins.operands);
    if (named) *named = false;
    if (!ins.target || !(ins.isCall || ins.isJump) || !ins.operands.starts_with("0x")) return raw;
    QString name = targetName(*ins.target);
    if (name.isEmpty() && proc_.moduleAt(*ins.target)) name = addressLabelText(*ins.target);
    if (name.isEmpty()) return raw;
    if (named) *named = true;
    return name.size() > 60 ? name.left(40) + QChar(0x2026) + name.right(19) : name;
}

int DisasmView::operandX(const Instruction& ins) const
{
    return std::max(opX_, mnemX_ + (static_cast<int>(ins.mnemonic.size()) + 1) * charW_);
}

QString DisasmView::targetPreview(const Instruction& ins) const
{
    const bool is64 = proc_.codeIs64(ins.address);
    std::optional<uint64_t> at;
    if (ins.target && (ins.isCall || ins.isJump)) at = ins.target;
    else if (ins.fixedAddress(is64)) at = ins.fixedAddress(is64);
    else if (ins.mem.present) {
        std::optional<CpuRegisters> regs;
        if (debugger_ && debugger_->stopped())
            if (const auto now = debugger_->registers(debugger_->currentThread()); now && now->rip == ins.address) regs = now;
        if (const auto seen = lastRegs_.find(ins.address); !regs && seen != lastRegs_.end()) regs = seen->second;
        if (regs) at = effectiveAddress(ins, *regs, is64);
    } else if (ins.imm && proc_.moduleAt(static_cast<uint64_t>(*ins.imm))) at = static_cast<uint64_t>(*ins.imm);
    return at ? previewAddress(proc_, symbols_, analysis_, *at, is64) : QString();
}

bool DisasmView::viewportEvent(QEvent* event)
{
    if (event->type() == QEvent::ToolTip) {
        const auto* help = static_cast<QHelpEvent*>(event);
        const int row = help->pos().y() / std::max(1, lineH_);
        const QString text = row >= 0 && row < static_cast<int>(clipped_.size()) ? clipped_[static_cast<size_t>(row)] : QString();
        QString shown = text.toHtmlEscaped().replace(QLatin1Char('\n'), QLatin1String("<br>"));
        if (row >= 0 && row < static_cast<int>(lines_.size()) && help->pos().x() >= mnemX_)
            if (const QString preview = targetPreview(lines_[static_cast<size_t>(row)]); !preview.isEmpty())
                shown += (shown.isEmpty() ? QString() : QStringLiteral("<hr>")) + preview;
        if (shown.isEmpty()) QToolTip::hideText();
        else QToolTip::showText(help->globalPos(), shown, viewport());
        return true;
    }
    return QAbstractScrollArea::viewportEvent(event);
}

void DisasmView::layoutColumns()
{
    // En caractères. Place souhaitée : flèches et pastilles, adresse, octets, instruction, commentaire.
    int address = 30, bytes = 22, operands = 36;
    const int comment = 28, fixed = 10 + 8;
    int missing = fixed + address + bytes + operands + comment - viewport()->width() / std::max(1, charW_);
    auto give = [&missing](int& column, int least) {
        const int n = std::clamp(missing, 0, column - least);
        column -= n;
        missing -= n;
    };
    give(address, 22);
    give(bytes, 13);
    give(operands, 26);
    if (missing > 0) { // trop étroit pour des octets utiles
        missing -= bytes;
        bytes = 0;
    }
    give(address, 16);
    shownBytes_ = std::min(6, (bytes - 2) / 3);
    if (bytes == 0) shownBytes_ = 0;
    arrowsW_ = 7 * charW_;
    addrX_ = arrowsW_ + 2 * charW_ + charW_ / 2; // colonne des pastilles de points d'arrêt entre les deux
    bytesX_ = addrX_ + address * charW_;
    mnemX_ = bytesX_ + bytes * charW_;
    opX_ = mnemX_ + 8 * charW_;
    commentX_ = opX_ + operands * charW_;
}

QString DisasmView::addressExpression(uint64_t address) const
{
    if (auto m = proc_.moduleAt(address))
        return QStringLiteral("\"%1\"+%2").arg(QString::fromStdString(m->name), QString::number(address - m->base, 16).toUpper());
    return QString::number(address, 16).toUpper();
}

std::map<uint64_t, QString> DisasmView::resolveNotes(bool bookmarks) const
{
    std::map<uint64_t, QString> out;
    if (!table_) return out;
    for (auto& n : bookmarks ? table_->bookmarks() : table_->comments())
        if (auto a = evaluateAddress(&proc_, n.address.toStdString())) out[*a] = n.text;
    return out;
}

void DisasmView::drawArrows(QPainter& p, int left, int right)
{
    // Sauts dont la source est visible : vers une ligne visible, ou vers le haut / le bas. Le saut sélectionné
    // garde sa flèche quand on fait défiler la vue vers sa destination : elle part alors du bord.
    struct Arrow {
        int from, to; // lignes ; -1 (au-dessus) ou rows (au-dessous)
        bool selected;
        int lane = 0;
        int ipState = 0; // saut de l'instruction courante : 1 pris, 2 non pris
    };
    std::vector<Arrow> arrows;
    const int rows = static_cast<int>(lines_.size());
    std::map<uint64_t, int> rowOf;
    for (int r = 0; r < rows; ++r) rowOf[lines_[static_cast<size_t>(r)].address] = r;
    for (int r = 0; r < rows; ++r) {
        const auto& ins = lines_[static_cast<size_t>(r)];
        if (!ins.isJump || !ins.target) continue;
        auto it = rowOf.find(*ins.target);
        int to = it != rowOf.end() ? it->second : (*ins.target < ins.address ? -1 : rows);
        if (to == r) continue;
        Arrow a{r, to, ins.address == sel_ || *ins.target == sel_};
        if (ipBranch_ && ipBranch_->first == ins.address) {
            a.ipState = ipBranch_->second ? 1 : 2;
            a.selected = true; // dessinée par-dessus les autres
        }
        arrows.push_back(a);
    }
    if (rows > 0 && !rowOf.count(sel_))
        if (auto ins = disassembleOne(proc_, sel_); ins && ins->isJump && ins->target) {
            const uint64_t first = lines_.front().address, last = lines_.back().address;
            const int from = sel_ < first ? -1 : rows;
            auto it = rowOf.find(*ins->target);
            const int to = it != rowOf.end() ? it->second : (*ins->target < first ? -1 : *ins->target > last ? rows : -2);
            // Destination hors de la vue, du même côté que le saut : rien ne traverse la vue.
            if (to != -2 && to != from) arrows.push_back({from, to, true});
        }
    // Voies : les sauts courts au plus près du code, les longs à gauche.
    std::sort(arrows.begin(), arrows.end(), [](const Arrow& a, const Arrow& b) {
        return std::abs(a.to - a.from) < std::abs(b.to - b.from);
    });
    std::vector<std::vector<std::pair<int, int>>> lanes(kMaxLanes);
    for (auto& a : arrows) {
        const int lo = std::min(a.from, a.to), hi = std::max(a.from, a.to);
        a.lane = kMaxLanes - 1;
        for (int l = 0; l < kMaxLanes; ++l) {
            bool free = true;
            for (auto& [s, e] : lanes[static_cast<size_t>(l)])
                if (!(hi < s || lo > e)) free = false;
            if (free) {
                a.lane = l;
                break;
            }
        }
        lanes[static_cast<size_t>(a.lane)].emplace_back(lo, hi);
    }
    const int step = std::max(3, (right - left) / (kMaxLanes + 1));
    p.save();
    p.setRenderHint(QPainter::Antialiasing, true);
    for (int pass = 0; pass < 2; ++pass) // les flèches sélectionnées par-dessus
        for (auto& a : arrows) {
            if (a.selected != (pass == 1)) continue;
            QColor c = a.ipState == 1 ? theme::Good : a.ipState == 2 ? Colors::Dim : Colors::Jump;
            if (!a.selected) c.setAlpha(110);
            p.setPen(QPen(c, a.selected ? 2 : 1, a.ipState == 2 ? Qt::DashLine : Qt::SolidLine));
            const int x = right - (a.lane + 1) * step;
            const bool fromVisible = a.from >= 0 && a.from < rows;
            const int y0 = a.from < 0 ? 0 : a.from >= rows ? viewport()->height() : a.from * lineH_ + lineH_ / 2;
            const int y1 = a.to < 0 ? 0 : a.to >= static_cast<int>(lines_.size()) ? viewport()->height() : a.to * lineH_ + lineH_ / 2;
            if (fromVisible) p.drawLine(right, y0, x, y0);
            p.drawLine(x, y0, x, y1);
            if (a.to >= 0 && a.to < static_cast<int>(lines_.size())) {
                p.drawLine(x, y1, right, y1);
                QPolygon head;
                head << QPoint(right, y1) << QPoint(right - 4, y1 - 3) << QPoint(right - 4, y1 + 3);
                p.setBrush(c);
                p.drawPolygon(head);
                p.setBrush(Qt::NoBrush);
            } else {
                const int dir = a.to < 0 ? 1 : -1; // pointe vers le bord
                QPolygon head;
                head << QPoint(x, y1) << QPoint(x - 3, y1 + dir * 5) << QPoint(x + 3, y1 + dir * 5);
                p.setBrush(c);
                p.drawPolygon(head);
                p.setBrush(Qt::NoBrush);
            }
        }
    p.restore();
}

void DisasmView::paintEvent(QPaintEvent*)
{
    QPainter p(viewport());
    p.setFont(font());
    QFontMetrics fm(font());
    charW_ = fm.horizontalAdvance(QLatin1Char('0'));
    lineH_ = fm.height();
    p.fillRect(viewport()->rect(), theme::surfaces().Panel);
    if (!proc_.isOpen()) {
        p.setPen(Colors::Dim);
        p.drawText(viewport()->rect(), Qt::AlignCenter, tr("Aucun processus ouvert"));
        return;
    }
    if (!disassemblerAvailable()) {
        p.setPen(Colors::Dim);
        p.drawText(viewport()->rect(), Qt::AlignCenter, tr("Désassembleur indisponible (DollyDbg compilé sans Capstone)"));
        return;
    }
    const int rows = visibleRows() + 1;
    lines_ = disassemble(proc_, top_, static_cast<size_t>(rows));
    if (lines_.empty()) {
        p.setPen(Colors::Dim);
        p.drawText(viewport()->rect(), Qt::AlignCenter,
                   tr("Mémoire illisible en %1").arg(QString::fromStdString(hexAddress(top_))));
        return;
    }
    layoutColumns();
    clipped_.assign(lines_.size(), {});
    const int rightEdge = viewport()->width() - charW_;
    const auto comments = resolveNotes(false), bookmarks = resolveNotes(true);
    // Destination du saut sélectionné : surlignée.
    std::optional<uint64_t> selTarget;
    for (auto& ins : lines_)
        if (ins.address == sel_ && ins.target) selTarget = ins.target;
    QColor regHl = Colors::Accent;
    regHl.setAlpha(70);
    QColor targetHl = Colors::Jump;
    targetHl.setAlpha(45);
    QColor ipHl = Colors::Jump;
    ipHl.setAlpha(80);
    std::map<uint64_t, Breakpoint> bpMarks;
    std::optional<uint64_t> ip;
    std::optional<CpuRegisters> ipRegs;
    if (debugger_ && debugger_->attached()) {
        for (auto& b : debugger_->breakpoints())
            if (b.kind == WatchKind::Execute) bpMarks[b.address] = b;
        if (debugger_->stopped())
            if (auto r = debugger_->registers(debugger_->currentThread())) {
                ip = r->rip;
                ipRegs = *r;
            }
    }
    // Saut conditionnel sur l'instruction courante : sera-t-il pris ?
    ipBranch_.reset();
    if (ip)
        for (auto& ins : lines_)
            if (ins.address == *ip) {
                if (auto t = branchTaken(ins, *ipRegs, proc_.codeIs64(ins.address))) ipBranch_ = {ins.address, *t};
                break;
            }
    for (int r = 0; r < static_cast<int>(lines_.size()); ++r) {
        const auto& ins = lines_[static_cast<size_t>(r)];
        const int y = r * lineH_ + fm.ascent();
        const int top = r * lineH_;
        if (ins.address == sel_) p.fillRect(arrowsW_, top, viewport()->width(), lineH_, palette().highlight());
        else if (selTarget && ins.address == *selTarget) p.fillRect(arrowsW_, top, viewport()->width(), lineH_, targetHl);
        // Code modifié : à la main (rouge) ou par un script actif de la table (orange).
        const bool manual = overlapsManualPatch(ins.address, ins.bytes.size());
        const int scriptRow = manual ? -1 : scriptPatchAt(ins.address, ins.bytes.size());
        const bool patched = manual || scriptRow >= 0;
        const QColor patchColor = manual ? Colors::Changed : Colors::Patch;
        if (patched) {
            if (ins.address != sel_) {
                QColor bg = patchColor;
                bg.setAlpha(40);
                p.fillRect(arrowsW_, top, viewport()->width(), lineH_, bg);
            }
            p.fillRect(0, top, 4, lineH_, patchColor);
        }
        if (visited_ && visited_->contains(ins.address)) {
            if (!patched && ins.address != sel_ && ins.address != ip && ins.address != selTarget)
                p.fillRect(arrowsW_, top, viewport()->width(), lineH_, theme::code::VisitedBackground);
            p.fillRect(5, top + 1, 3, lineH_ - 2, theme::code::Visited);
        }
        if (bookmarks.count(ins.address)) p.fillRect(addrX_ - 4, top + 2, 3, lineH_ - 4, Colors::Accent);
        // Labo : instruction touchée par des octets de l'entrée.
        const std::vector<int>* labBytes = nullptr;
        if (labMarks_)
            if (const auto it = labMarks_->find(ins.address); it != labMarks_->end()) labBytes = &it->second;
        if (labBytes) p.fillRect(arrowsW_ - 2, top, 3, lineH_, Colors::Call);
        // Point d'arrêt (pastille) et instruction courante (triangle) du débogueur.
        if (auto bp = bpMarks.find(ins.address); bp != bpMarks.end()) {
            p.save();
            p.setRenderHint(QPainter::Antialiasing, true);
            QColor c = bp->second.enabled ? Colors::Changed : Colors::Dim;
            p.setBrush(c);
            p.setPen(bp->second.condition.empty() ? Qt::NoPen : QPen(Colors::Accent, 2));
            const int rad = std::max(3, lineH_ / 3);
            p.drawEllipse(QPoint(arrowsW_ + charW_, top + lineH_ / 2), rad, rad);
            p.restore();
        }
        if (ip && ins.address == *ip) {
            if (ins.address != sel_) p.fillRect(addrX_ - 1, top, viewport()->width(), lineH_, ipHl);
            QPolygon tri;
            const int cx = arrowsW_ + charW_, cy = top + lineH_ / 2, h = std::max(3, lineH_ / 3);
            tri << QPoint(cx - h, cy - h) << QPoint(cx + h, cy) << QPoint(cx - h, cy + h);
            p.save();
            p.setRenderHint(QPainter::Antialiasing, true);
            p.setPen(Qt::NoPen);
            p.setBrush(Colors::Jump);
            p.drawPolygon(tri);
            p.restore();
        }
        bool fnStart = false;
        QString at = addressLabel(ins.address, &fnStart);
        if (fnStart && r > 0) {
            p.setPen(Colors::Dim);
            p.drawLine(arrowsW_, top, viewport()->width(), top);
        }
        p.setPen(proc_.moduleAt(ins.address) ? Colors::Static : Colors::Dim);
        p.drawText(addrX_, y, fm.elidedText(at, Qt::ElideMiddle, bytesX_ - addrX_ - charW_));
        p.setPen(patched ? patchColor : Colors::Dim);
        if (shownBytes_ > 0) {
            const size_t shown = static_cast<size_t>(shownBytes_);
            QString bytes = QString::fromStdString(toHex(ins.bytes.data(), std::min(ins.bytes.size(), shown)));
            if (ins.bytes.size() > shown) bytes += "…";
            p.drawText(bytesX_, y, bytes);
        }
        QColor c = palette().text().color();
        if (ins.mnemonic.rfind('j', 0) == 0) c = Colors::Jump;
        else if (ins.mnemonic.rfind("call", 0) == 0) c = Colors::Call;
        else if (ins.mnemonic.rfind("ret", 0) == 0) c = Colors::Changed;
        else if (ins.mnemonic == "nop" || ins.mnemonic == "int3" || ins.mnemonic == "db") c = Colors::Dim;
        p.setPen(c);
        p.drawText(mnemX_, y, QString::fromStdString(ins.mnemonic));
        const int opX = operandX(ins);
        bool named = false;
        const QString operands = operandText(ins, &named);
        if (highlightReg_ >= 0)
            forEachWord(ins.operands, [&](std::string_view w, size_t pos) {
                if (registerFamily(w) == highlightReg_)
                    p.fillRect(opX + static_cast<int>(pos) * charW_ - 1, top + 1, static_cast<int>(w.size()) * charW_ + 2,
                               lineH_ - 2, regHl);
            });
        p.setPen(named ? Colors::Static : palette().text().color());
        const QString shownOperands = fm.elidedText(operands, Qt::ElideRight, rightEdge - opX);
        p.drawText(opX, y, shownOperands);
        bool cut = shownOperands != operands;
        // Commentaire : celui de l'utilisateur, sinon les informations calculées.
        const int commentX = std::max(commentX_, opX + (static_cast<int>(operands.size()) + 3) * charW_);
        auto user = comments.find(ins.address);
        QString note = user != comments.end() ? user->second : autoComment(ins);
        int noteX = commentX;
        QString tags; // marques devant le commentaire, pour l'infobulle
        auto drawTag = [&](const QString& tag, const QColor& color) {
            const QString shown = noteX + 6 * charW_ < rightEdge ? fm.elidedText(tag, Qt::ElideRight, rightEdge - noteX) : QString();
            p.setPen(color);
            p.drawText(noteX, y, shown);
            cut |= shown != tag;
            tags += tag;
            noteX += fm.horizontalAdvance(tag);
        };
        if (redirectFrom_ && *redirectFrom_ == ins.address) {
            const QString tag = tr("↷ destination : clic droit sur la ligne voulue (Échap pour annuler)  ");
            drawTag(tag, Colors::Accent);
        }
        if (ipBranch_ && ipBranch_->first == ins.address) {
            const QString tag = ipBranch_->second ? tr("▶ saut pris  ") : tr("✕ saut non pris  ");
            drawTag(tag, ipBranch_->second ? theme::Good : theme::Bad);
        }
        if (ip && ins.address == *ip && call_)
            if (QString call = call_(ins); !call.isEmpty()) {
                // Appel : juste après l'instruction, sans répéter le nom qu'elle donne déjà ; les arguments ont plus de place.
                if (ins.isCall) noteX = opX + (static_cast<int>(operands.size()) + 2) * charW_;
                if (const qsizetype name = call.indexOf(QLatin1Char('(')); ins.isCall && operands.startsWith(call.left(name))) call.remove(0, name);
                drawTag(QStringLiteral("▶ ") + call + QStringLiteral("  "), Colors::Accent);
            }
        if (labBytes) {
            const QString tag = (labBytes->size() > 1 ? tr("◆ octets %1  ") : tr("◆ octet %1  ")).arg(ranges(*labBytes));
            drawTag(tag, Colors::Call);
        }
        if (patched) {
            // Origine du patch, avant le commentaire.
            const QString tag = QStringLiteral("; [%1] ").arg(scriptRow >= 0 ? table_->entry(scriptRow).description : tr("modifié"));
            drawTag(tag, patchColor);
        }
        if (!note.isEmpty()) {
            // Entier, ou coupé s'il en reste assez pour le comprendre ; sinon rien, l'infobulle de la ligne le donne.
            const QString text = (patched ? QString() : QStringLiteral("; ")) + note;
            const int room = rightEdge - noteX;
            const bool fits = fm.horizontalAdvance(text) <= room;
            p.setPen(user != comments.end() ? Colors::Accent : Colors::Dim);
            if (fits || room >= 12 * charW_) p.drawText(noteX, y, fm.elidedText(text, Qt::ElideRight, room));
            cut |= !fits;
        }
        if (cut) {
            QStringList full{QString::fromStdString(ins.mnemonic) + QLatin1Char(' ') + operands};
            if (!tags.isEmpty()) full << tags.trimmed();
            if (!note.isEmpty()) full << note;
            clipped_[static_cast<size_t>(r)] = full.join(QLatin1Char('\n'));
        }
    }
    drawArrows(p, 2, arrowsW_ - 2);
}

void DisasmView::keyPressEvent(QKeyEvent* e)
{
    auto selIndex = [&]() -> int {
        for (size_t i = 0; i < lines_.size(); ++i)
            if (lines_[i].address == sel_) return static_cast<int>(i);
        return -1;
    };
    int idx = selIndex();
    if (e->matches(QKeySequence::Back)) return back();
    if (e->matches(QKeySequence::Forward)) return forward();
    if (e->matches(QKeySequence::Find)) return searchDialog();
    if (e->key() == Qt::Key_B && (e->modifiers() & Qt::ControlModifier)) return addBookmark();
    if (e->key() == Qt::Key_N && !(e->modifiers() & Qt::ControlModifier)) return emit labelRequested(sel_);
    switch (e->key()) {
    case Qt::Key_Down:
        if (idx >= 0 && idx + 1 < static_cast<int>(lines_.size())) select(lines_[static_cast<size_t>(idx + 1)].address);
        if (idx + 2 >= visibleRows()) scrollLines(1);
        return;
    case Qt::Key_Up:
        if (idx > 0) select(lines_[static_cast<size_t>(idx - 1)].address);
        else if (auto prev = previousInstruction(proc_, sel_)) {
            top_ = prev->address;
            select(prev->address);
        }
        return;
    case Qt::Key_F2: editSelected(); return;
    case Qt::Key_Semicolon: editComment(); return;
    case Qt::Key_X: emit findReferences(sel_); return;
    case Qt::Key_G: emit graphRequested(sel_); return;
    case Qt::Key_PageDown: scrollLines(visibleRows() - 1); return;
    case Qt::Key_PageUp: scrollLines(-(visibleRows() - 1)); return;
    case Qt::Key_Return:
    case Qt::Key_Enter:
        if (idx >= 0)
            if (auto t = branchTarget(lines_[static_cast<size_t>(idx)])) follow(*t);
        return;
    case Qt::Key_Backspace:
        back();
        return;
    case Qt::Key_Escape:
        highlightReg_ = -1;
        redirectFrom_.reset();
        viewport()->update();
        return;
    default: QAbstractScrollArea::keyPressEvent(e);
    }
}

void DisasmView::mousePressEvent(QMouseEvent* e)
{
    if (e->button() == Qt::BackButton) return back();
    if (e->button() == Qt::ForwardButton) return forward();
    int row = static_cast<int>(e->position().y()) / std::max(1, lineH_);
    if (row < 0 || row >= static_cast<int>(lines_.size())) return;
    const auto& ins = lines_[static_cast<size_t>(row)];
    // Clic dans la colonne des pastilles : point d'arrêt.
    const int x = static_cast<int>(e->position().x());
    if (e->button() == Qt::LeftButton && x >= arrowsW_ && x < addrX_ - 4) {
        select(ins.address);
        emit toggleBreakpoint(ins.address);
        return;
    }
    // Clic sur un registre des opérandes : toutes ses occurrences sont surlignées.
    const int col = (static_cast<int>(e->position().x()) - operandX(ins)) / std::max(1, charW_);
    int family = -1;
    if (e->position().x() >= operandX(ins))
        forEachWord(ins.operands, [&](std::string_view w, size_t pos) {
            if (col >= static_cast<int>(pos) && col < static_cast<int>(pos + w.size())) family = registerFamily(w);
        });
    if (e->button() == Qt::LeftButton) highlightReg_ = family;
    select(ins.address);
}

void DisasmView::mouseDoubleClickEvent(QMouseEvent* e)
{
    mousePressEvent(e);
    if (e->button() != Qt::LeftButton) return;
    for (auto& i : lines_)
        if (i.address == sel_)
            if (auto t = branchTarget(i)) follow(*t);
}

void DisasmView::wheelEvent(QWheelEvent* e) { scrollLines(-e->angleDelta().y() / 40); }

void DisasmView::editComment()
{
    if (!table_) return;
    const QString key = addressExpression(sel_);
    QString current;
    for (auto& n : table_->comments())
        if (n.address == key) current = n.text;
    bool ok = false;
    QString text = QInputDialog::getText(this, tr("Commentaire"),
                                         tr("Commentaire pour %1 (vide pour le supprimer) :")
                                             .arg(QString::fromStdString(proc_.describeAddress(sel_))),
                                         QLineEdit::Normal, current, &ok);
    if (ok) table_->setComment(key, text);
}

void DisasmView::addBookmark()
{
    if (!table_) return;
    bool fn = false;
    bool ok = false;
    QString name = QInputDialog::getText(this, tr("Marque-page"), tr("Nom du marque-page :"), QLineEdit::Normal,
                                         addressLabel(sel_, &fn), &ok);
    if (ok) table_->addBookmark(addressExpression(sel_), name);
}

void DisasmView::searchDialog()
{
    bool ok = false;
    QString text = QInputDialog::getText(this, tr("Rechercher une instruction"),
                                         tr("Texte à chercher dans le code du module (ex. : + 0x190, cmovb, call) :"),
                                         QLineEdit::Normal, QString(), &ok);
    if (ok && !text.trimmed().isEmpty()) emit searchInstructions(sel_, text.trimmed());
}

void DisasmView::makeInjection(const QString& captureRegister)
{
    std::string err, pointer;
    auto script = injectionScript(proc_, sel_, &err, captureRegister.toStdString(), &pointer);
    if (!script) {
        QMessageBox::warning(this, tr("Injection de code"), QString::fromStdString(err));
        return;
    }
    const QString where = QString::fromStdString(proc_.describeAddress(sel_));
    const QString title = captureRegister.isEmpty()
                              ? tr("Injection : %1").arg(where)
                              : tr("Pointeur %1 (%2 en %3)").arg(QString::fromStdString(pointer), captureRegister, functionName(sel_).isEmpty() ? where : addressLabelText(sel_));
    ScriptEditor ed(proc_, title, QString::fromStdString(*script), this);
    if (ed.exec() == QDialog::Accepted) emit addScript(ed.description(), ed.script());
}

void DisasmView::patchJump(int kind, bool asScript, std::optional<uint64_t> from, std::optional<uint64_t> dest)
{
    const uint64_t at = from.value_or(sel_);
    auto ins = disassembleOne(proc_, at);
    if (!ins) return;
    std::string err;
    uint64_t to = dest.value_or(0);
    if (kind == int(JumpPatch::Redirect) && !dest) {
        bool ok = false;
        // Destination actuelle écrite comme dans la marge, si l'expression se relit telle quelle.
        QString current;
        if (ins->target) {
            current = addressLabelText(*ins->target);
            if (evaluateAddress(&proc_, current.toStdString()) != ins->target) current = QString::number(*ins->target, 16).toUpper();
        }
        const QString expr = QInputDialog::getText(this, tr("Rediriger le saut"),
                                                   tr("Nouvelle destination (adresse, symbole, fonction+décalage comme dans la marge) :"), QLineEdit::Normal,
                                                   current, &ok);
        if (!ok || expr.trimmed().isEmpty()) return;
        auto a = evaluateAddress(&proc_, expr.trimmed().toStdString(), &err);
        if (!a) {
            QMessageBox::warning(this, tr("Rediriger le saut"), QString::fromStdString(err));
            return;
        }
        to = *a;
    }
    auto bytes = jumpPatchBytes(*ins, static_cast<JumpPatch>(kind), &err, to);
    if (!bytes) {
        QMessageBox::warning(this, tr("Patch du saut"), QString::fromStdString(err));
        return;
    }
    if (!asScript) {
        writePatch(at, *bytes);
        return;
    }
    static const char* what[] = {QT_TR_NOOP("Saut inversé"), QT_TR_NOOP("Saut toujours pris"), QT_TR_NOOP("Saut jamais pris"),
                                 QT_TR_NOOP("Saut redirigé")};
    QString desc = tr(what[kind]);
    if (kind == int(JumpPatch::Redirect)) desc += QStringLiteral(" → %1").arg(addressLabelText(to));
    auto script = replaceScript(proc_, at, *bytes, desc.toStdString(), &err);
    if (!script) {
        QMessageBox::warning(this, tr("Patch du saut"), QString::fromStdString(err));
        return;
    }
    ScriptEditor ed(proc_, QStringLiteral("%1 : %2").arg(desc, addressLabelText(at)), QString::fromStdString(*script), this);
    if (ed.exec() == QDialog::Accepted) emit addScript(ed.description(), ed.script());
}

void DisasmView::nopScript()
{
    auto ins = disassembleOne(proc_, sel_);
    if (!ins) return;
    std::string err;
    auto script = replaceScript(proc_, sel_, std::vector<uint8_t>(ins->bytes.size(), 0x90), tr("Instruction supprimée (NOP)").toStdString(), &err);
    if (!script) {
        QMessageBox::warning(this, tr("Script"), QString::fromStdString(err));
        return;
    }
    ScriptEditor ed(proc_, tr("NOP : %1").arg(addressLabelText(sel_)), QString::fromStdString(*script), this);
    if (ed.exec() == QDialog::Accepted) emit addScript(ed.description(), ed.script());
}

void DisasmView::nopSelected()
{
    auto ins = disassembleOne(proc_, sel_);
    if (!ins) return;
    writePatch(sel_, std::vector<uint8_t>(ins->bytes.size(), 0x90));
}

void DisasmView::restoreSelected()
{
    emit restoreRequested(sel_);
    viewport()->update();
}

bool DisasmView::isPatched(uint64_t address) const
{
    return overlapsCodePatch(*patched_, address);
}

bool DisasmView::overlapsManualPatch(uint64_t address, size_t size) const
{
    return overlapsCodePatch(*patched_, address, size);
}

int DisasmView::scriptPatchAt(uint64_t address, size_t size) const
{
    if (!table_) return -1;
    const uint64_t end = address + std::max<size_t>(size, 1);
    const auto& entries = table_->entries();
    for (size_t r = 0; r < entries.size(); ++r) {
        const auto& e = entries[r];
        if (e.kind != CheatEntry::Script || !e.state || !e.state->enabled) continue;
        for (auto& [a, orig] : e.state->backup)
            if (a < end && a + orig.size() > address) return static_cast<int>(r);
    }
    return -1;
}

bool DisasmView::writePatch(uint64_t at, const std::vector<uint8_t>& bytes)
{
    QString err;
    if (!writeCodePatch(proc_, *patched_, at, bytes, &err)) {
        QMessageBox::warning(this, tr("Modifier l'instruction"), tr("Écriture impossible : ") + err);
        return false;
    }
    emit patchesChanged();
    viewport()->update();
    return true;
}

void DisasmView::editSelected()
{
    PatchDialog dlg(proc_, sel_, true, [this](uint64_t a) { return isPatched(a); }, this);
    if (!dlg.valid() || dlg.exec() != QDialog::Accepted) return;
    if (dlg.choice() == PatchDialog::Choice::Apply) writePatch(dlg.address(), dlg.patch());
    else if (dlg.choice() == PatchDialog::Choice::Script) emit addScript(dlg.scriptDescription(), dlg.script());
}

void DisasmView::makeSignature()
{
    std::string mod, err;
    auto sig = cm::makeSignature(proc_, sel_, &mod, &err);
    if (!sig) {
        QMessageBox::warning(this, tr("Signature"), QString::fromStdString(err));
        return;
    }
    QMessageBox box(this);
    box.setWindowTitle(tr("Signature AOB"));
    box.setText(tr("Signature unique dans %1 :\n\n%2").arg(QString::fromStdString(mod), QString::fromStdString(*sig)));
    auto* copy = box.addButton(tr("Copier"), QMessageBox::ActionRole);
    auto* asScript = box.addButton(tr("Créer un script…"), QMessageBox::ActionRole);
    asScript->setToolTip(tr("Ouvre la modification de l'instruction : NOP ou nouveau code, puis script pour la table."));
    box.addButton(QMessageBox::Close);
    box.exec();
    if (box.clickedButton() == copy) QApplication::clipboard()->setText(QString::fromStdString(*sig));
    if (box.clickedButton() == asScript) editSelected();
}


void DisasmView::contextMenuEvent(QContextMenuEvent* e)
{
    QPoint menuPos = e->globalPos();
    if (e->reason() == QContextMenuEvent::Keyboard) {
        // La position de la souris n'a aucun rapport avec la ligne choisie au clavier.
        for (size_t i = 0; i < lines_.size(); ++i)
            if (lines_[i].address == sel_) menuPos = viewport()->mapToGlobal(QPoint(12, (int(i) + 1) * lineH_));
    } else {
        int row = viewport()->mapFrom(this, e->pos()).y() / std::max(1, lineH_);
        if (row >= 0 && row < static_cast<int>(lines_.size())) select(lines_[static_cast<size_t>(row)].address);
    }
    QMenu m(this);
    const uint64_t a = sel_;
    std::optional<Instruction> cur;
    for (auto& i : lines_)
        if (i.address == a) cur = i;
    // Destination d'un saut en cours de choix : cette ligne.
    if (redirectFrom_) {
        const uint64_t from = *redirectFrom_;
        const QString src = addressLabelText(from);
        if (a != from) {
            m.addAction(tr("Rediriger le saut de %1 ici").arg(src), this, [this, from, a] {
                redirectFrom_.reset();
                patchJump(int(JumpPatch::Redirect), false, from, a);
            });
            m.addAction(icon("script"), tr("Rediriger le saut de %1 ici (script pour la table)").arg(src), this, [this, from, a] {
                redirectFrom_.reset();
                patchJump(int(JumpPatch::Redirect), true, from, a);
            });
        }
        m.addAction(tr("Annuler le choix de la destination"), this, [this] {
            redirectFrom_.reset();
            viewport()->update();
        });
        m.addSeparator();
    }
    if (cur)
        if (auto t = branchTarget(*cur)) m.addAction(tr("Suivre le saut / l'appel"), this, [this, t] { follow(*t); });
    auto* edit = m.addAction(tr("Modifier l'instruction…"), this, &DisasmView::editSelected);
    edit->setShortcut(Qt::Key_F2); // affiché dans le menu ; la touche est gérée par keyPressEvent
    m.addAction(tr("Remplacer par des NOP"), this, &DisasmView::nopSelected);
    if (!patched_->empty()) m.addAction(tr("Restaurer le code d'origine"), this, &DisasmView::restoreSelected);
    if (cur && cur->relativeBranch && !cur->isCall) {
        auto* jp = m.addMenu(tr("Patch du saut"));
        if (cur->conditional) {
            jp->addAction(tr("Inverser la condition"), this, [this] { patchJump(int(JumpPatch::Invert), false); });
            jp->addAction(tr("Toujours sauter"), this, [this] { patchJump(int(JumpPatch::Always), false); });
            jp->addAction(tr("Ne jamais sauter"), this, [this] { patchJump(int(JumpPatch::Never), false); });
        }
        jp->addAction(tr("Rediriger vers…"), this, [this] { patchJump(int(JumpPatch::Redirect), false); });
        jp->addAction(tr("Choisir la destination dans le code"), this, [this, a] {
            redirectFrom_ = a;
            viewport()->update();
        });
    }
    m.addAction(tr("Créer une signature AOB…"), this, &DisasmView::makeSignature);
    {
        // Modèles de scripts pour la table : retrouvés par signature, restaurés à la désactivation.
        auto* sm = m.addMenu(icon("script"), tr("Script pour la table"));
        sm->addAction(tr("Supprimer l'instruction (NOP)"), this, &DisasmView::nopScript);
        if (cur && cur->conditional && cur->relativeBranch) {
            sm->addAction(tr("Inverser le saut"), this, [this] { patchJump(int(JumpPatch::Invert), true); });
            sm->addAction(tr("Toujours sauter"), this, [this] { patchJump(int(JumpPatch::Always), true); });
            sm->addAction(tr("Ne jamais sauter"), this, [this] { patchJump(int(JumpPatch::Never), true); });
        }
        if (cur && cur->relativeBranch && !cur->isCall)
            sm->addAction(tr("Rediriger le saut vers…"), this, [this] { patchJump(int(JumpPatch::Redirect), true); });
        sm->addAction(tr("Injection de code…"), this, [this] { makeInjection(); });
        sm->addSeparator();
        // Capturer le registre de base de l'opérande mémoire : pointeur stable vers la structure.
        QStringList regs;
        if (cur && cur->mem.present && cur->mem.base < 16 && cur->mem.base != 7) {
            static const char* names[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                                          "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
            regs << QString::fromLatin1(names[cur->mem.base]);
        }
        for (const QString& r : std::as_const(regs))
            sm->addAction(tr("Capturer %1 dans un pointeur (structure à [%1+%2])")
                              .arg(r, QString::number(cur->mem.disp, 16).toUpper()),
                          this, [this, r] { makeInjection(r); });
        sm->addAction(tr("Capturer un registre dans un pointeur…"), this, [this] {
            bool ok = false;
            const QString r = QInputDialog::getText(this, tr("Capturer un registre"),
                                                    tr("Registre à ranger dans le pointeur à chaque passage (ex. : rdi, r13) :"),
                                                    QLineEdit::Normal, QStringLiteral("rdi"), &ok);
            if (ok && !r.trimmed().isEmpty()) makeInjection(r.trimmed());
        });
    }
    m.addSeparator();
    {
        const bool has = debugger_ && debugger_->attached() && debugger_->breakpointAt(a);
        auto* bp = m.addAction(icon("breakpoint"), has ? tr("Retirer le point d'arrêt") : tr("Point d'arrêt"), this, [this, a] { emit toggleBreakpoint(a); });
        bp->setShortcut(Qt::Key_F5);
        m.addAction(tr("Point d'arrêt conditionnel…"), this, [this, a] { emit conditionalBreakpoint(a); });
        m.addAction(tr("Point d'arrêt matériel (exécution)"), this, [this, a] { emit hardwareBreakpoint(a); });
        m.addAction(tr("Modifier les registres à cet endroit…"), this, [this, a] { emit changeRegisters(a); });
        // Point d'arrêt journal ; sur le jmp d'un switch (répartiteur de machine virtuelle), le cas pris.
        QString suggestion = tr("passage {hits}");
        QString label = tr("Point d'arrêt journal…");
        if (auto an = analysisAt(a))
            if (const cm::JumpTable* t = an->jumpTableAt(a); t && t->indexReg < 16) {
                static const char* const names[16] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                                                       "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
                suggestion = tr("cas {%1:d}").arg(QString::fromLatin1(names[t->indexReg]));
                // « jmp rax » : la destination du cas (bloc du graphe, double-clic dans le journal regroupé).
                if (cur && cur->mem.present == false) {
                    const int dest = cm::registerFamily(cur->operands);
                    if (dest >= 0 && dest < 16) suggestion += QStringLiteral(" \u2192 {%1}").arg(QString::fromLatin1(names[dest]));
                }
                label = tr("Journaliser le cas pris à chaque passage…");
            }
        m.addAction(label, this, [this, a, suggestion] { emit logBreakpoint(a, suggestion); });
        if (debugger_ && debugger_->stopped()) {
            auto* run = m.addAction(icon("runToCursor"), tr("Exécuter jusqu'ici"), this, [this, a] { emit runToCursor(a); });
            run->setShortcut(Qt::Key_F4);
            m.addAction(icon("setIp"), tr("Placer rip ici"), this, [this, a] { emit setInstructionPointer(a); });
        }
    }
    m.addSeparator();
    m.addAction(tr("Compter les exécutions de cette instruction"), this,
                [this, a] { emit watch(a, 1, WatchKind::Execute); });
    // Lecture du code par le programme (somme de contrôle, recherche d'int3) : surveillance matérielle en lecture
    // sur les 8 octets alignés qui contiennent l'instruction ; l'exécution elle-même ne la déclenche pas.
    m.addAction(tr("Qu'est-ce qui lit ce code ?"), this, [this, a] { emit watch(a & ~7ull, 8, WatchKind::Access); })
        ->setToolTip(tr("Instructions du programme qui lisent ou modifient ces octets de code (vérification d'intégrité)."));
    if (cur && cur->mem.present && !cur->ripTarget()) {
        const Instruction ins = *cur;
        m.addAction(tr("Quelles adresses cette instruction accède-t-elle ?"), this, [this, ins] { emit accessList(ins); });
    }
    if (cur && cur->mem.present && !cur->mem.segment) {
        // « dword ptr [rbx + 0x10] » : [rbx+0x10], lu comme l'instruction le lit. [rip ± X] : l'adresse ne change pas.
        QString expression;
        if (const auto fixed = cur->fixedAddress(proc_.codeIs64(a))) {
            const auto module = proc_.moduleAt(*fixed);
            expression = module ? QStringLiteral("[\"%1\"+%2]").arg(QString::fromStdString(module->name), QString::number(*fixed - module->base, 16).toUpper())
                                : QStringLiteral("[%1]").arg(QString::fromStdString(hexAddress(*fixed)));
        } else {
            static const QRegularExpression brackets(QStringLiteral("\\[[^\\]]+\\]"));
            expression = brackets.match(QString::fromStdString(cur->operands)).captured().remove(QLatin1Char(' '));
        }
        const QString mnemonic = QString::fromStdString(cur->mnemonic);
        int type = -1;
        if (cur->mnemonic != "lea") {
            if (cur->mem.size == 4) type = static_cast<int>(mnemonic.endsWith(QLatin1String("ss")) ? ValueType::Float : ValueType::Int32);
            else if (cur->mem.size == 8 && mnemonic.endsWith(QLatin1String("sd"))) type = static_cast<int>(ValueType::Double);
            else if (cur->mem.size == 2) type = static_cast<int>(ValueType::Int16);
            else if (cur->mem.size == 1) type = static_cast<int>(ValueType::Byte);
        }
        if (!expression.isEmpty()) m.addAction(tr("Surveiller %1").arg(expression), this, [this, expression, type] { emit watchExpression(expression, type); });
    }
    auto* refs = m.addAction(tr("Références à cette adresse…"), this, [this, a] { emit findReferences(a); });
    refs->setShortcut(Qt::Key_X);
    if (cur && cur->mem.present && !cur->ripTarget() && cur->mem.base != kNoReg && cur->mem.disp != 0) {
        const int64_t disp = cur->mem.disp;
        const uint8_t size = cur->mem.size;
        const QString off = disp < 0 ? QStringLiteral("-0x%1").arg(QString::number(-disp, 16).toUpper())
                                     : QStringLiteral("+0x%1").arg(QString::number(disp, 16).toUpper());
        m.addAction(tr("Accès au même champ (%1)").arg(off), this, [this, a, disp, size] { emit fieldAccesses(a, disp, size); });
    }
    auto* find = m.addAction(tr("Rechercher une instruction…"), this, &DisasmView::searchDialog);
    find->setShortcut(QKeySequence::Find);
    if (!functionName(a).isEmpty())
        m.addAction(tr("Rechercher dans cette fonction…"), this, [this, a] {
            bool ok = false;
            const QString text = QInputDialog::getText(this, tr("Rechercher dans la fonction"),
                                                       tr("Texte à chercher dans %1 (ex. : 0x190, cmovb) :").arg(functionName(a)),
                                                       QLineEdit::Normal, QString(), &ok);
            if (ok && !text.trimmed().isEmpty()) emit searchInFunction(a, text.trimmed());
        });
    auto* graph = m.addAction(icon("graph"), tr("Graphe de la fonction"), this, [this, a] { emit graphRequested(a); });
    graph->setShortcut(Qt::Key_G);
    m.addAction(icon("callstack"), tr("Arbre des appels"), this, [this, a] { emit callTreeRequested(a); });
    m.addAction(icon("decompiler"), tr("Décompiler (pseudo-C)"), this, [this] { emit decompileRequested(); });
    m.addAction(icon("lab"), tr("Étudier cette fonction dans le Labo"), this, [this, a] { emit labRequested(a); });
    m.addAction(icon("lab"), tr("Que se passe-t-il jusqu'ici ? (Labo)"), this, [this, a] { emit labStopRequested(a); });
    m.addAction(icon("string"), tr("Textes déchiffrés par cette fonction"), this, [this, a] { emit hiddenTextsRequested(a); });
    if (visited_ && !visited_->empty()) m.addAction(tr("Effacer les marques d'exécution"), this, &DisasmView::clearVisitedCodeRequested);
    if (labMarks_ && !labMarks_->empty()) m.addAction(tr("Effacer les marques du Labo"), this, &DisasmView::clearLabMarksRequested);
    if (!analysisAt(a) && proc_.moduleAt(a))
        m.addAction(icon("analysis"), tr("Analyser ce module"), this, [this, a] { emit analyzeRequested(a); });
    m.addSeparator();
    if (table_) {
        auto* com = m.addAction(tr("Commentaire…"), this, &DisasmView::editComment);
        com->setShortcut(Qt::Key_Semicolon);
        auto* lab = m.addAction(tr("Étiquette…"), this, [this, a] { emit labelRequested(a); });
        lab->setShortcut(Qt::Key_N);
        auto* bm = m.addAction(tr("Ajouter un marque-page…"), this, &DisasmView::addBookmark);
        bm->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_B));
        if (!table_->bookmarks().isEmpty()) {
            auto* sub = m.addMenu(tr("Marque-pages"));
            for (auto& b : table_->bookmarks()) {
                const QString expr = b.address;
                sub->addAction(b.text, this, [this, expr] {
                    if (auto t = evaluateAddress(&proc_, expr.toStdString())) follow(*t);
                });
            }
            const QString here = addressExpression(a);
            if (std::any_of(table_->bookmarks().begin(), table_->bookmarks().end(),
                            [&](const CheatTableModel::Note& n) { return n.address == here; })) {
                sub->addSeparator();
                sub->addAction(tr("Retirer ce marque-page"), this, [this, here] { table_->removeBookmark(here); });
            }
        }
        m.addSeparator();
    }
    m.addAction(tr("Afficher dans l'éditeur hexa"), this, [this, a] { emit followInHex(a); });
    m.addAction(tr("Copier l'adresse"), this,
                [this, a] { QApplication::clipboard()->setText(QString::fromStdString(proc_.describeAddress(a))); });
    if (cur)
        m.addAction(tr("Copier l'instruction"), this, [cur] {
            QApplication::clipboard()->setText(QString::fromStdString(toHex(cur->bytes.data(), cur->bytes.size()) +
                                                                      "  " + cur->text()));
        });
    m.exec(menuPos);
}

