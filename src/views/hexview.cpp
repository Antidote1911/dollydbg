// Vue hexadécimale (reprise de CheatMagic, licence MIT).
#include "hexview.h"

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

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QDateTime>
#include <QInputDialog>
#include <QKeyEvent>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPolygon>
#include <QPushButton>
#include <QScrollBar>
#include <QTimer>

#include <algorithm>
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
    return QString::fromStdString(hexAddress(a)).rightJustified(proc.is64Bit() ? 12 : 8, '0');
}
} // namespace


HexView::HexView(Process& proc, QWidget* parent) : QAbstractScrollArea(parent), proc_(proc)
{
    setFont(monospaceFont());
    viewport()->setCursor(Qt::IBeamCursor);
    setFocusPolicy(Qt::StrongFocus);
    setupScrollBar(this, [this](int d) { scrollRows(d); });
    auto* t = new QTimer(this);
    connect(t, &QTimer::timeout, viewport(), qOverload<>(&QWidget::update));
    t->start(250);
}

int HexView::visibleRows() const { return std::max(1, viewport()->height() / std::max(1, lineH_)); }

void HexView::setAddress(uint64_t address, bool select)
{
    top_ = address & ~uint64_t(kBytesPerRow - 1);
    if (select) {
        sel_ = address;
        lowNibble_ = false;
        emit selectionChanged(sel_);
    }
    viewport()->update();
}

void HexView::scrollRows(int64_t rows)
{
    top_ += static_cast<uint64_t>(rows * kBytesPerRow);
    viewport()->update();
}

void HexView::ensureVisible()
{
    const uint64_t rows = static_cast<uint64_t>(visibleRows());
    if (sel_ < top_) top_ = sel_ & ~uint64_t(kBytesPerRow - 1);
    else if (sel_ >= top_ + rows * kBytesPerRow) top_ = (sel_ & ~uint64_t(kBytesPerRow - 1)) - (rows - 1) * kBytesPerRow;
}

void HexView::paintEvent(QPaintEvent*)
{
    QPainter p(viewport());
    p.setFont(font());
    QFontMetrics fm(font());
    charW_ = fm.horizontalAdvance(QLatin1Char('0'));
    lineH_ = fm.height();
    p.fillRect(viewport()->rect(), palette().base());
    const int rows = visibleRows() + 1;
    const int addrChars = proc_.is64Bit() ? 12 : 8;
    const int hexX = (addrChars + 2) * charW_;
    const int asciiX = hexX + (kBytesPerRow * 3 + 1) * charW_;
    std::vector<uint8_t> buf(static_cast<size_t>(rows * kBytesPerRow));
    std::vector<bool> ok(static_cast<size_t>(rows), false);
    if (proc_.isOpen()) {
        size_t got = proc_.read(top_, buf.data(), buf.size());
        for (int r = 0; r < rows; ++r) {
            size_t off = static_cast<size_t>(r * kBytesPerRow);
            if (off + kBytesPerRow <= got) ok[static_cast<size_t>(r)] = true;
            else ok[static_cast<size_t>(r)] = proc_.readExact(top_ + off, buf.data() + off, kBytesPerRow);
        }
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    std::map<uint64_t, uint8_t> seen;
    for (int r = 0; r < rows; ++r) {
        const int y = r * lineH_ + fm.ascent();
        const uint64_t rowAddr = top_ + static_cast<uint64_t>(r * kBytesPerRow);
        p.setPen(Colors::Dim);
        p.drawText(0, y, addrText(proc_, rowAddr));
        for (int c = 0; c < kBytesPerRow; ++c) {
            const uint64_t a = rowAddr + static_cast<uint64_t>(c);
            const int x = hexX + c * 3 * charW_;
            const int ax = asciiX + c * charW_;
            if (a == sel_) {
                QColor hl = palette().highlight().color();
                p.fillRect(x - 1, r * lineH_, 2 * charW_ + 2, lineH_, hl);
                p.fillRect(ax, r * lineH_, charW_, lineH_, hl.darker(140));
                if (hasFocus()) p.fillRect(x + (lowNibble_ ? charW_ : 0), r * lineH_ + lineH_ - 2, charW_, 2, Qt::white);
            }
            if (!ok[static_cast<size_t>(r)]) {
                p.setPen(Colors::Dim);
                p.drawText(x, y, QStringLiteral("??"));
                continue;
            }
            uint8_t b = buf[static_cast<size_t>(r * kBytesPerRow + c)];
            auto it = last_.find(a);
            if (it != last_.end() && it->second != b) changedAt_[a] = now;
            seen[a] = b;
            auto ch = changedAt_.find(a);
            bool changed = ch != changedAt_.end() && now - ch->second < 1500;
            p.setPen(changed ? Colors::Changed : (b == 0 ? Colors::Dim : palette().text().color()));
            p.drawText(x, y, QString::fromStdString(toHex(&b, 1)));
            p.drawText(ax, y, QString(QChar((b >= 0x20 && b < 0x7f) ? b : '.')));
        }
    }
    last_ = std::move(seen);
    for (auto it = changedAt_.begin(); it != changedAt_.end();)
        it = (now - it->second > 3000) ? changedAt_.erase(it) : std::next(it);
}

void HexView::keyPressEvent(QKeyEvent* e)
{
    const int64_t page = static_cast<int64_t>(visibleRows()) * kBytesPerRow;
    auto move = [&](int64_t d) {
        sel_ += static_cast<uint64_t>(d);
        lowNibble_ = false;
        ensureVisible();
        emit selectionChanged(sel_);
        viewport()->update();
    };
    switch (e->key()) {
    case Qt::Key_Left: move(-1); return;
    case Qt::Key_Right: move(1); return;
    case Qt::Key_Up: move(-kBytesPerRow); return;
    case Qt::Key_Down: move(kBytesPerRow); return;
    case Qt::Key_PageUp: top_ -= static_cast<uint64_t>(page); move(-page); return;
    case Qt::Key_PageDown: top_ += static_cast<uint64_t>(page); move(page); return;
    default: break;
    }
    QString t = e->text();
    if (t.size() == 1 && proc_.isOpen()) {
        bool okDigit = false;
        int d = t.toInt(&okDigit, 16);
        if (okDigit) {
            uint8_t b = 0;
            if (!proc_.readExact(sel_, &b, 1)) return;
            b = lowNibble_ ? static_cast<uint8_t>((b & 0xF0) | d) : static_cast<uint8_t>((b & 0x0F) | (d << 4));
            if (!proc_.write(sel_, &b, 1)) {
                QMessageBox::warning(this, tr("Écriture"), QString::fromStdString(proc_.lastError()));
                return;
            }
            if (lowNibble_) move(1);
            else lowNibble_ = true;
            viewport()->update();
            return;
        }
    }
    QAbstractScrollArea::keyPressEvent(e);
}

void HexView::mousePressEvent(QMouseEvent* e)
{
    const int addrChars = proc_.is64Bit() ? 12 : 8;
    const int hexX = (addrChars + 2) * charW_;
    const int asciiX = hexX + (kBytesPerRow * 3 + 1) * charW_;
    int row = static_cast<int>(e->position().y()) / std::max(1, lineH_);
    int x = static_cast<int>(e->position().x());
    int col = -1;
    if (x >= hexX && x < asciiX - charW_) col = (x - hexX) / (3 * charW_);
    else if (x >= asciiX) col = (x - asciiX) / charW_;
    if (col >= 0 && col < kBytesPerRow) {
        sel_ = top_ + static_cast<uint64_t>(row * kBytesPerRow + col);
        lowNibble_ = false;
        emit selectionChanged(sel_);
        viewport()->update();
    }
}

void HexView::wheelEvent(QWheelEvent* e)
{
    scrollRows(-e->angleDelta().y() / 40);
}

void HexView::contextMenuEvent(QContextMenuEvent* e)
{
    QMenu m(this);
    const uint64_t a = sel_;
    auto* add = m.addMenu(tr("Ajouter l'adresse à la table"));
    for (auto t : {ValueType::Byte, ValueType::Int16, ValueType::Int32, ValueType::Int64, ValueType::Float,
                   ValueType::Double})
        add->addAction(QString::fromUtf8(valueTypeLabel(t)), this, [this, a, t] { emit addToTable(a, t); });
    m.addSeparator();
    m.addAction(tr("Qu'est-ce qui écrit à cette adresse ?"), this, [this, a] { emit watch(a, 4, WatchKind::Write); });
    m.addAction(tr("Qu'est-ce qui accède à cette adresse ?"), this, [this, a] { emit watch(a, 4, WatchKind::Access); });
    m.addSeparator();
    m.addAction(icon("struct"), tr("Disséquer comme une structure"), this, [this, a] { emit dissect(a); });
    m.addSeparator();
    m.addAction(tr("Point d'arrêt à l'écriture (4 octets)"), this, [this, a] { emit dataBreakpoint(a, WatchKind::Write); });
    m.addAction(tr("Point d'arrêt à l'accès (4 octets)"), this, [this, a] { emit dataBreakpoint(a, WatchKind::Access); });
    m.addAction(icon("cpu"), tr("Désassembler ici"), this, [this, a] { emit showCode(a); });
    m.addSeparator();
    m.addAction(tr("Copier l'adresse"), this,
                [a] { QApplication::clipboard()->setText(QString::fromStdString(hexAddress(a))); });
    m.addAction(tr("Copier 16 octets (hexa)"), this, [this, a] {
        uint8_t b[16];
        size_t n = proc_.read(a, b, 16);
        QApplication::clipboard()->setText(QString::fromStdString(toHex(b, n)));
    });
    m.exec(e->globalPos());
}

