#include "modulebar.h"

#include "accessibility.h"
#include "analysis.hpp"
#include "cheattable.h"
#include "disasmview.h"
#include "symbols.hpp"
#include "theme.h"
#include "workspace.h"

#include <QHelpEvent>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QToolTip>
#include <algorithm>
#include <cmath>

ModuleBar::ModuleBar(Workspace& ws, DisasmView& view) : ws_(ws), view_(view)
{
    setObjectName("cpuModuleBar");
    setAccessibleName(tr("Navigation dans le module"));
    setFocusPolicy(Qt::StrongFocus);
    setFixedHeight(18);
    setCursor(Qt::PointingHandCursor);
    hide();
    connect(&view, &DisasmView::selectionChanged, this, [this](uint64_t a) {
        if (!contains(a)) refresh();
        else if (hasFocus()) preview(a);
        else update();
    });
    connect(&ws, &Workspace::processChanged, this, [this] {
        drag_ = -1;
        preview_.reset();
        refresh();
    });
    connect(&ws, &Workspace::stopStateChanged, this, &ModuleBar::refresh);
    connect(&ws, &Workspace::debugStateChanged, this, &ModuleBar::refreshMarks);
    connect(&ws, &Workspace::visitedCodeChanged, this, qOverload<>(&QWidget::update));
    connect(&ws, &Workspace::breakpointsChanged, this, &ModuleBar::refreshMarks);
    connect(ws.table(), &CheatTableModel::notesChanged, this, &ModuleBar::refreshMarks);
}

bool ModuleBar::contains(uint64_t a) const { return a >= module_.base && a - module_.base < module_.size; }

void ModuleBar::refresh()
{
    module_ = ws_.isOpen() ? ws_.process().moduleAt(view_.selection()).value_or(cm::ModuleInfo{}) : cm::ModuleInfo{};
    regions_.clear();
    if (module_.size)
        for (const auto& r : ws_.process().regions())
            if (r.end() > module_.base && r.base < module_.end()) regions_.push_back(r);
    if (preview_ && !contains(*preview_)) preview_.reset();
    setVisible(module_.size != 0);
    refreshMarks();
    if (hasFocus() && module_.size) preview(preview_.value_or(view_.selection()));
}

void ModuleBar::refreshMarks()
{
    ip_ = 0;
    breaks_.clear();
    bookmarks_.clear();
    if (!module_.size) return;
    if (ws_.attached()) {
        auto* dbg = ws_.debugger();
        if (ws_.stopped())
            if (auto regs = dbg->registers(dbg->currentThread())) ip_ = regs->rip;
        for (const auto& b : dbg->breakpoints())
            if (b.kind == cm::WatchKind::Execute && contains(b.address)) breaks_[b.address] = b.enabled;
    }
    for (const auto& mark : ws_.table()->bookmarks())
        if (auto a = ws_.resolve(mark.address); a && contains(*a)) bookmarks_[*a] = mark.text;
    update();
}

int ModuleBar::position(uint64_t a) const
{
    if (module_.size < 2 || width() < 2 || a <= module_.base) return 0;
    return qRound(double(std::min(a - module_.base, module_.size - 1)) / double(module_.size - 1) * (width() - 1));
}

uint64_t ModuleBar::addressAt(int x) const
{
    if (!module_.size || width() < 2) return module_.base;
    x = std::clamp(x, 0, width() - 1);
    // Chaque pixel peut couvrir de nombreuses instructions. Viser le repère exact quand il en porte un.
    for (const auto& [a, enabled] : breaks_)
        if (position(a) == x) return a;
    for (const auto& [a, name] : bookmarks_)
        if (position(a) == x) return a;
    if (ip_ && contains(ip_) && position(ip_) == x) return ip_;
    const uint64_t span = module_.size - 1, w = width() - 1;
    return module_.base + span / w * x + (span % w * x + w / 2) / w;
}

const cm::MemoryRegion* ModuleBar::regionAt(uint64_t a) const
{
    for (const auto& r : regions_)
        if (a >= r.base && a < r.end()) return &r;
    return nullptr;
}

QString ModuleBar::description(int x) const
{
    return descriptionAt(addressAt(x));
}

QString ModuleBar::descriptionAt(uint64_t a) const
{
    if (!contains(a)) return {};
    const auto* r = regionAt(a);
    const QString kind = !r || !r->readable ? tr("Zone inaccessible") : r->executable ? tr("Code") :
                         r->writable ? tr("Données modifiables") : tr("Données en lecture seule");
    QStringList lines{QString::fromStdString(ws_.process().describeAddress(a)) + QStringLiteral("  0x%1").arg(a, 0, 16), kind};
    if (const auto section = ws_.symbols()->sectionAt(a); !section.empty())
        lines.back() += QStringLiteral(" • ") + QString::fromStdString(section);
    const auto name = cm::symbolicName(ws_.symbols(), ws_.analysis(a).get(), a);
    if (!name.empty()) lines << QString::fromStdString(name);
    if (auto i = breaks_.find(a); i != breaks_.end()) lines << (i->second ? tr("Point d'arrêt") : tr("Point d'arrêt désactivé"));
    if (auto i = bookmarks_.find(a); i != bookmarks_.end()) lines << tr("Marque-page • %1").arg(i->second);
    if (ws_.visitedCode().contains(a)) lines << tr("Instruction observée");
    if (a == ip_) lines << tr("Instruction courante");
    return lines.join(QLatin1Char('\n'));
}

void ModuleBar::paintEvent(QPaintEvent*)
{
    QPainter p(this);
    const auto& s = theme::surfaces();
    p.fillRect(rect(), s.Panel);
    if (!module_.size) return;
    p.fillRect(0, 4, width(), 10, QBrush(s.TextFaint, Qt::BDiagPattern));
    for (const auto& r : regions_) {
        if (!r.readable) continue;
        const int from = position(r.base), to = position(r.end());
        p.fillRect(from, 4, std::max(1, to - from + (to == width() - 1)), 10,
                   r.executable ? theme::code::Call : r.writable ? theme::code::Patch : s.TextFaint);
    }
    // Même pour une longue trace, ne dessiner qu'une fois chaque pixel de la bande.
    const auto& seen = ws_.visitedCode();
    for (auto it = seen.lower_bound(module_.base); it != seen.end() && contains(*it);) {
        const int x = position(*it);
        p.fillRect(x, 14, 2, 4, theme::code::Visited);
        ++it;
        if (it != seen.end() && contains(*it) && position(*it) == x && width() > 1) {
            const uint64_t next = module_.base + uint64_t(std::ceil((x + 0.5) * double(module_.size - 1) / (width() - 1)));
            if (next > *it) it = seen.lower_bound(next);
        }
    }
    for (const auto& [a, name] : bookmarks_) p.fillRect(position(a) - 1, 0, 3, 8, theme::Good);
    for (const auto& [a, enabled] : breaks_) p.fillRect(position(a) - 1, 9, 3, 9, enabled ? theme::Bad : s.TextDim);
    if (ip_ && contains(ip_)) {
        const int x = position(ip_);
        p.setPen(s.Panel);
        p.setBrush(theme::Accent);
        p.drawPolygon(QPolygon{{x - 5, 0}, {x + 5, 0}, {x, 9}});
    }
    if (hasFocus()) {
        p.setPen(theme::Accent);
        p.setBrush(Qt::NoBrush);
        p.drawRect(rect().adjusted(0, 0, -1, -1));
    }
    const int cursor = drag_ >= 0 ? drag_ : position(preview_.value_or(view_.selection()));
    p.fillRect(cursor - 2, 4, 5, 10, s.Panel);
    p.fillRect(cursor - 1, 3, 3, 12, s.Text);
}

void ModuleBar::preview(uint64_t address)
{
    preview_ = address;
    accessibility::describeSelection(this, descriptionAt(address));
    update();
}

void ModuleBar::focusInEvent(QFocusEvent* e)
{
    QWidget::focusInEvent(e);
    preview(view_.selection());
}

void ModuleBar::focusOutEvent(QFocusEvent* e)
{
    preview_.reset();
    drag_ = -1;
    QWidget::focusOutEvent(e);
    update();
}

void ModuleBar::keyPressEvent(QKeyEvent* e)
{
    if (!module_.size || e->modifiers() != Qt::NoModifier) return QWidget::keyPressEvent(e);
    const auto at = preview_.value_or(view_.selection());
    switch (e->key()) {
    case Qt::Key_Home: return preview(module_.base);
    case Qt::Key_End: return preview(module_.end() - 1);
    case Qt::Key_Left: return preview(addressAt(position(at) - 1));
    case Qt::Key_Right: return preview(addressAt(position(at) + 1));
    case Qt::Key_Up:
    case Qt::Key_Down:
    case Qt::Key_PageUp:
    case Qt::Key_PageDown: {
        const bool forward = e->key() == Qt::Key_Down || e->key() == Qt::Key_PageDown;
        std::optional<uint64_t> next;
        auto consider = [&](uint64_t a) {
            if (!contains(a)) return;
            if (forward ? (a > at && (!next || a < *next)) : (a < at && (!next || a > *next))) next = a;
        };
        if (e->key() == Qt::Key_PageUp || e->key() == Qt::Key_PageDown) {
            for (const auto& region : regions_)
                if (region.readable) consider(std::max(region.base, module_.base));
        } else {
            for (const auto& mark : bookmarks_) consider(mark.first);
            for (const auto& point : breaks_) consider(point.first);
            if (ip_) consider(ip_);
        }
        if (next) preview(*next);
        return;
    }
    case Qt::Key_Escape: return view_.setFocus();
    case Qt::Key_Space:
    case Qt::Key_Enter:
    case Qt::Key_Return: return activate(at);
    default: QWidget::keyPressEvent(e);
    }
}

bool ModuleBar::event(QEvent* e)
{
    if (e->type() != QEvent::ToolTip) return QWidget::event(e);
    auto* help = static_cast<QHelpEvent*>(e);
    QToolTip::showText(help->globalPos(), description(help->pos().x()).toHtmlEscaped().replace('\n', "<br>"), this);
    return true;
}

void ModuleBar::mousePressEvent(QMouseEvent* e)
{
    if (e->button() != Qt::LeftButton) return;
    drag_ = e->pos().x();
    update();
}

void ModuleBar::mouseMoveEvent(QMouseEvent* e)
{
    if (drag_ < 0) return;
    drag_ = std::clamp(e->pos().x(), 0, std::max(0, width() - 1));
    QToolTip::showText(e->globalPosition().toPoint(), description(drag_).toHtmlEscaped().replace('\n', "<br>"), this);
    update();
}

void ModuleBar::mouseReleaseEvent(QMouseEvent* e)
{
    if (e->button() != Qt::LeftButton || drag_ < 0) return;
    drag_ = -1;
    QToolTip::hideText();
    update();
    activate(addressAt(e->pos().x()));
}

void ModuleBar::activate(uint64_t a)
{
    const auto* r = regionAt(a);
    if (!r || !r->readable) return;
    if (r->executable) {
        view_.navigateTo(a);
        view_.setFocus();
    } else emit ws_.dataRequested(a);
}
