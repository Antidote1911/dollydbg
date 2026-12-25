#include "hexeditor.h"

#include "icons.h"
#include "process.hpp"
#include "style.h"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QHelpEvent>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPlainTextEdit>
#include <QProgressDialog>
#include <QSaveFile>
#include <QScrollBar>
#include <QSettings>
#include <QTimer>
#include <QToolTip>

#include <algorithm>

using namespace hex;

Progress modalProgress(QWidget* parent, const QString& label)
{
    auto dialog = std::make_shared<QProgressDialog>(label, QCoreApplication::translate("HexEditor", "Annuler"), 0, 1000, parent);
    // Toute l'application : un panneau détaché pourrait sinon modifier ou fermer le document en cours de lecture.
    dialog->setWindowModality(Qt::ApplicationModal);
    dialog->setMinimumDuration(300);
    dialog->setAutoReset(false);
    return [dialog](double done) {
        dialog->setValue(static_cast<int>(1000 * done)); // traite aussi les événements
        return !dialog->wasCanceled();
    };
}

// ====================================================================== document

HexDocument::HexDocument(std::unique_ptr<ByteSource> source, QObject* parent)
    : QObject(parent), src_(std::move(source)), history_(*src_)
{
    history_.changed = [this] {
        emit changed();
        if (history_.dirty() != wasDirty_) {
            wasDirty_ = history_.dirty();
            emit dirtyChanged();
        }
    };
    loadBookmarks();
}

bool HexDocument::isMemory() const { return dynamic_cast<const ProcessSource*>(src_.get()) != nullptr; }

QString HexDocument::name() const
{
    if (isMemory()) {
        const QString proc = QString::fromStdString(src_->name());
        return proc.isEmpty() ? tr("Mémoire") : tr("Mémoire de %1").arg(proc);
    }
    return QString::fromStdString(src_->name());
}

QString HexDocument::title() const { return name() + (dirty() ? QStringLiteral(" *") : QString()); }

QString HexDocument::path() const
{
    if (auto* f = dynamic_cast<const FileSource*>(src_.get())) return QString::fromStdString(f->path());
    return {};
}

bool HexDocument::dirty() const { return !isMemory() && history_.dirty(); }

bool HexDocument::save(QString* error, const Progress& progress)
{
    auto* f = file();
    if (!f) return true;
    std::string e;
    if (!f->save(&e, progress)) {
        if (error) *error = QString::fromStdString(e);
        return false;
    }
    history_.markSaved();
    saveBookmarks();
    return true;
}

bool HexDocument::saveAs(const QString& path, QString* error, const Progress& progress)
{
    auto* f = file();
    if (!f) return false;
    std::string e;
    if (!f->saveAs(path.toStdString(), &e, progress)) {
        if (error) *error = QString::fromStdString(e);
        return false;
    }
    history_.markSaved();
    saveBookmarks();
    emit dirtyChanged();
    return true;
}

bool HexDocument::overwrite(uint64_t at, const std::vector<uint8_t>& bytes, QString* error, bool merge)
{
    std::string e;
    if (history_.overwrite(at, bytes, &e, merge)) return true;
    if (error) *error = QString::fromStdString(e);
    return false;
}

bool HexDocument::insert(uint64_t at, const std::vector<uint8_t>& bytes, QString* error)
{
    std::string e;
    if (history_.insert(at, bytes, &e)) return true;
    if (error) *error = QString::fromStdString(e);
    return false;
}

bool HexDocument::erase(uint64_t at, uint64_t length, QString* error)
{
    std::string e;
    if (history_.erase(at, length, &e)) return true;
    if (error) *error = QString::fromStdString(e);
    return false;
}

std::vector<uint8_t> HexDocument::read(uint64_t at, size_t n) const
{
    std::vector<uint8_t> out(n);
    out.resize(src_->read(at, out.data(), n));
    return out;
}

void HexDocument::addBookmark(const Bookmark& b)
{
    bookmarks_.append(b);
    saveBookmarks();
    emit bookmarksChanged();
}

void HexDocument::updateBookmark(int index, const Bookmark& b)
{
    if (index < 0 || index >= bookmarks_.size()) return;
    bookmarks_[index] = b;
    saveBookmarks();
    emit bookmarksChanged();
}

void HexDocument::removeBookmark(int index)
{
    if (index < 0 || index >= bookmarks_.size()) return;
    bookmarks_.removeAt(index);
    saveBookmarks();
    emit bookmarksChanged();
}

const HexDocument::Bookmark* HexDocument::bookmarkAt(uint64_t offset) const
{
    // Le dernier ajouté l'emporte (signets superposés).
    for (int i = static_cast<int>(bookmarks_.size()) - 1; i >= 0; --i) {
        const auto& b = bookmarks_[i];
        if (offset >= b.begin && offset < b.begin + std::max<uint64_t>(b.size, 1)) return &b;
    }
    return nullptr;
}

// Signets d'un fichier : enregistrés dans les préférences, par chemin.
static QString bookmarksKey(const QString& path)
{
    return QStringLiteral("hexBookmarks/") + QString::fromLatin1(QCryptographicHash::hash(path.toUtf8(), QCryptographicHash::Sha1).toHex().left(16));
}

void HexDocument::loadBookmarks()
{
    if (path().isEmpty()) return;
    const QJsonArray a = QJsonDocument::fromJson(QSettings().value(bookmarksKey(path())).toByteArray()).array();
    for (const auto& v : a) {
        const QJsonObject o = v.toObject();
        Bookmark b;
        b.begin = o.value("begin").toString().toULongLong();
        b.size = o.value("size").toString().toULongLong();
        b.name = o.value("name").toString();
        b.comment = o.value("comment").toString();
        b.color = QColor(o.value("color").toString());
        bookmarks_.append(b);
    }
}

void HexDocument::saveBookmarks() const
{
    if (path().isEmpty()) return;
    QJsonArray a;
    for (const auto& b : bookmarks_)
        a.append(QJsonObject{{"begin", QString::number(b.begin)},
                             {"size", QString::number(b.size)},
                             {"name", b.name},
                             {"comment", b.comment},
                             {"color", b.color.name()}});
    QSettings s;
    if (a.isEmpty()) s.remove(bookmarksKey(path()));
    else s.setValue(bookmarksKey(path()), QJsonDocument(a).toJson(QJsonDocument::Compact));
}

void HexDocument::setTemplate(std::shared_ptr<tpl::Result> r)
{
    template_ = std::move(r);
    spans_ = template_ ? tpl::spans(*template_) : std::vector<tpl::Span>{};
    emit templateChanged();
}

const tpl::Span* HexDocument::spanAt(uint64_t offset) const
{
    // Dernière plage qui commence avant 'offset' et le contient (plages triées par début).
    auto it = std::upper_bound(spans_.begin(), spans_.end(), offset, [](uint64_t v, const tpl::Span& s) { return v < s.offset; });
    for (int guard = 0; it != spans_.begin() && guard < 64; ++guard) {
        --it;
        if (offset < it->offset + it->size) return &*it;
    }
    return nullptr;
}

void HexDocument::setHits(std::vector<uint64_t> hits, uint64_t length)
{
    hits_ = std::move(hits);
    hitLen_ = length;
    emit hitsChanged();
}

bool HexDocument::isHit(uint64_t offset) const
{
    if (hits_.empty() || !hitLen_) return false;
    auto it = std::upper_bound(hits_.begin(), hits_.end(), offset);
    if (it == hits_.begin()) return false;
    --it;
    return offset < *it + hitLen_;
}

// ====================================================================== vue

namespace {
constexpr int kMid = 500;
constexpr int kHeaderGap = 4;

constexpr uint64_t kMaxSelectionInMemory = 256ull << 20;

QString hexText(uint64_t v, int digits) { return QStringLiteral("%1").arg(v, digits, 16, QLatin1Char('0')).toUpper(); }
} // namespace

HexEditor::HexEditor(HexDocument* doc, QWidget* parent) : QAbstractScrollArea(parent), doc_(doc)
{
    setFont(monospaceFont());
    viewport()->setCursor(Qt::IBeamCursor);
    viewport()->setMouseTracking(true);
    setFocusPolicy(Qt::StrongFocus);
    setAttribute(Qt::WA_InputMethodEnabled, false);
    scrollVirtual_ = doc_->isMemory();
    readOnly_ = doc_->source().readOnly();
    QFontMetrics fm(font());
    charW_ = fm.horizontalAdvance(QLatin1Char('0'));
    lineH_ = fm.height();
    connect(verticalScrollBar(), &QScrollBar::valueChanged, this, [this](int v) {
        if (scrollVirtual_) {
            if (v == kMid) return;
            QSignalBlocker b(verticalScrollBar());
            verticalScrollBar()->setValue(kMid);
            scrollRows(v - kMid);
            return;
        }
        top_ = v == verticalScrollBar()->maximum() ? lastTop() : static_cast<uint64_t>(v) * rowsPerStep_ * static_cast<uint64_t>(bpr_);
        emit topChanged(top_);
        viewport()->update();
    });
    connect(doc_, &HexDocument::changed, this, [this] {
        updateScrollBar();
        viewport()->update();
    });
    for (auto sig : {&HexDocument::bookmarksChanged, &HexDocument::templateChanged, &HexDocument::hitsChanged})
        connect(doc_, sig, viewport(), qOverload<>(&QWidget::update));
    if (doc_->isMemory()) {
        // Mémoire vivante : relue régulièrement, octets changés signalés.
        auto* t = new QTimer(this);
        connect(t, &QTimer::timeout, viewport(), qOverload<>(&QWidget::update));
        t->start(250);
    }
    updateScrollBar();
}

int HexEditor::visibleRows() const { return std::max(1, (viewport()->height() - lineH_ - kHeaderGap) / std::max(1, lineH_)); }

uint64_t HexEditor::rowOf(uint64_t offset) const { return offset - offset % static_cast<uint64_t>(bpr_); }

int HexEditor::byteX(int col) const
{
    const int addr = (doc_->source().addressDigits() + 2) * charW_;
    int gaps = group_ > 1 ? col / group_ : col;
    if (group_ == 1 && bpr_ > 8) gaps += col / 8; // séparation au milieu de la ligne
    return addr + col * 2 * charW_ + gaps * charW_;
}

int HexEditor::hexWidth() const { return byteX(bpr_) - byteX(0); }

void HexEditor::updateScrollBar()
{
    auto* sb = verticalScrollBar();
    QSignalBlocker b(sb);
    if (scrollVirtual_) {
        sb->setRange(0, 2 * kMid);
        sb->setValue(kMid);
        sb->setPageStep(20);
        return;
    }
    const uint64_t last = lastTop(), bpr = static_cast<uint64_t>(bpr_), maxTop = last / bpr;
    // Au-delà de 2 milliards de lignes, la barre avance de plusieurs lignes par cran.
    constexpr uint64_t kMaxSteps = 1'000'000'000;
    rowsPerStep_ = maxTop / kMaxSteps + 1;
    sb->setRange(0, static_cast<int>((maxTop + rowsPerStep_ - 1) / rowsPerStep_));
    sb->setPageStep(static_cast<int>(std::max<uint64_t>(1, static_cast<uint64_t>(visibleRows()) / rowsPerStep_)));
    sb->setSingleStep(1);
    top_ = std::min(top_, last);
    sb->setValue(top_ == last ? sb->maximum() : static_cast<int>(top_ / bpr / rowsPerStep_));
}

uint64_t HexEditor::lastTop() const
{
    const uint64_t bpr = static_cast<uint64_t>(bpr_), vis = static_cast<uint64_t>(visibleRows());
    const uint64_t rows = doc_->source().size() / bpr + 1; // avec la position d'ajout
    return rows > vis ? (rows - vis) * bpr : 0;
}

void HexEditor::setTopOffset(uint64_t top)
{
    top_ = rowOf(top);
    updateScrollBar();
    viewport()->update();
}

void HexEditor::scrollRows(int64_t rows)
{
    const int64_t delta = rows * bpr_;
    if (delta < 0 && static_cast<uint64_t>(-delta) > top_) top_ = 0;
    else top_ += static_cast<uint64_t>(delta);
    if (!scrollVirtual_) updateScrollBar(); // borne top_
    emit topChanged(top_);
    viewport()->update();
}

void HexEditor::ensureCursorVisible()
{
    const uint64_t rows = static_cast<uint64_t>(visibleRows());
    const uint64_t row = rowOf(cursor_);
    if (row < top_) top_ = row;
    else if (row >= top_ + rows * static_cast<uint64_t>(bpr_)) top_ = row - (rows - 1) * static_cast<uint64_t>(bpr_);
    updateScrollBar();
    emit topChanged(top_);
}

uint64_t HexEditor::selectionBegin() const { return hasSelection() ? std::min(anchor_, cursor_) : cursor_; }

uint64_t HexEditor::selectionEnd() const { return (hasSelection() ? std::max(anchor_, cursor_) : cursor_) + 1; }

std::vector<uint8_t> HexEditor::selectedBytes() const
{
    const uint64_t b = selectionBegin(), e = selectionEnd();
    if (e - b > kMaxSelectionInMemory) return {};
    return doc_->read(b, static_cast<size_t>(e - b));
}

bool HexEditor::tooLarge()
{
    if (selectionEnd() - selectionBegin() <= kMaxSelectionInMemory) return false;
    showError(tr("Sélection trop grande (%1 Mio au plus).").arg(kMaxSelectionInMemory >> 20));
    return true;
}

void HexEditor::setCursorInternal(uint64_t to)
{
    if (fileMode()) to = std::min<uint64_t>(to, doc_->source().size());
    cursor_ = to;
    lowNibble_ = false;
    ensureCursorVisible();
    emit cursorChanged(cursor_);
    emit selectionChanged();
    viewport()->update();
}

void HexEditor::moveCursor(uint64_t to, bool extend)
{
    if (extend) {
        if (!hasSelection()) {
            anchor_ = cursor_;
            selecting_ = true;
        }
    } else {
        selecting_ = false;
        anchor_ = to;
        if (fileMode()) anchor_ = std::min<uint64_t>(anchor_, doc_->source().size());
    }
    setCursorInternal(to);
    if (!extend) anchor_ = cursor_;
}

void HexEditor::gotoOffset(uint64_t offset, bool select)
{
    if (select) moveCursor(offset, false);
    top_ = rowOf(offset);
    // Quelques lignes de contexte au-dessus.
    const uint64_t ctx = static_cast<uint64_t>(std::min(4, visibleRows() / 4)) * static_cast<uint64_t>(bpr_);
    top_ = top_ > ctx ? top_ - ctx : 0;
    updateScrollBar();
    emit topChanged(top_);
    viewport()->update();
}

void HexEditor::selectRange(uint64_t begin, uint64_t end)
{
    const bool nonempty = end > begin;
    if (end <= begin) end = begin + 1;
    const bool visible = begin >= top_ && end <= top_ + static_cast<uint64_t>(visibleRows() * bpr_);
    if (!visible) gotoOffset(begin, false);
    anchor_ = begin;
    selecting_ = nonempty;
    cursor_ = end - 1;
    lowNibble_ = false;
    emit cursorChanged(cursor_);
    emit selectionChanged();
    viewport()->update();
}

void HexEditor::setBytesPerRow(int n)
{
    wanted_ = bpr_ = std::clamp(n, 1, 64);
    fitWidth();
    top_ = rowOf(top_);
    updateScrollBar();
    ensureCursorVisible();
    viewport()->update();
}

void HexEditor::setFitWidth(bool on)
{
    fitWidth_ = on;
    setBytesPerRow(wanted_);
}

int HexEditor::textX() const { return byteX(bpr_) + charW_; }

void HexEditor::fitWidth()
{
    if (!fitWidth_) return;
    const int before = bpr_;
    bpr_ = wanted_;
    for (int n : {48, 32, 24, 16, 8}) {
        if (textX() + bpr_ * charW_ <= viewport()->width()) break;
        if (n < bpr_) bpr_ = n;
    }
    if (bpr_ != before) top_ = rowOf(top_);
}

void HexEditor::setGroupSize(int n)
{
    group_ = std::max(1, n);
    viewport()->update();
}

void HexEditor::setInsertMode(bool on)
{
    insert_ = on && doc_->source().resizable();
    emit status(insert_ ? tr("Mode insertion") : tr("Mode remplacement"));
    viewport()->update();
}

void HexEditor::setByteColors(bool on)
{
    byteColors_ = on;
    viewport()->update();
}

void HexEditor::setReadOnly(bool on)
{
    readOnly_ = on || doc_->source().readOnly();
    viewport()->update();
}

void HexEditor::setCompareWith(HexEditor* other, HexEditor* third)
{
    compare_ = other;
    compareThird_ = third;
    viewport()->update();
}

QColor HexEditor::byteColor(uint8_t b) const
{
    if (!byteColors_) return b ? theme::surfaces().Text : theme::surfaces().TextDim;
    if (b == 0) return theme::surfaces().TextFaint;
    if (b == 0xFF) return theme::code::Patch;
    if (b >= 0x20 && b < 0x7F) return theme::surfaces().Text;
    if (b < 0x20 || b == 0x7F) return theme::code::Call;
    return QColor(0xd8, 0xb0, 0x70);
}

void HexEditor::paintEvent(QPaintEvent*)
{
    QPainter p(viewport());
    p.setFont(font());
    QFontMetrics fm(font());
    charW_ = fm.horizontalAdvance(QLatin1Char('0'));
    lineH_ = fm.height();
    p.fillRect(viewport()->rect(), theme::surfaces().Panel);

    if (auto* memory = dynamic_cast<const ProcessSource*>(&doc_->source()); memory && !memory->process().isOpen()) {
        p.setPen(theme::surfaces().TextDim);
        p.drawText(viewport()->rect(), Qt::AlignCenter, tr("Aucun processus ouvert"));
        return;
    }

    const int digits = doc_->source().addressDigits();
    const int textX = this->textX();
    const int rows = visibleRows() + 1;
    const ByteSource& src = doc_->source();
    const bool files = fileMode();
    const uint64_t size = src.size();

    // En-tête : numéros de colonne.
    p.fillRect(0, 0, viewport()->width(), lineH_ + 2, theme::surfaces().Header);
    p.setPen(theme::surfaces().TextDim);
    p.drawText(charW_ / 2, fm.ascent() + 1, files ? tr("Décalage") : tr("Adresse"));
    for (int c = 0; c < bpr_; ++c) p.drawText(byteX(c), fm.ascent() + 1, hexText(static_cast<uint64_t>(c), 2));
    for (int c = 0; c < bpr_; ++c)
        p.drawText(textX + c * charW_, fm.ascent() + 1, QString(QChar(QLatin1Char("0123456789ABCDEF"[c % 16]))));
    const int y0 = lineH_ + kHeaderGap;

    // Octets visibles.
    const size_t n = static_cast<size_t>(rows) * static_cast<size_t>(bpr_);
    std::vector<uint8_t> buf(n);
    std::vector<bool> ok;
    src.read(top_, buf.data(), n, &ok);
    std::vector<uint8_t> other;
    std::vector<bool> otherOk;
    if (compare_) {
        other.resize(n);
        // Comparaison au même décalage relatif au début de chaque document.
        const uint64_t rel = top_ - src.base();
        compare_->document()->source().read(compare_->document()->source().base() + rel, other.data(), n, &otherOk);
    }
    std::vector<uint8_t> third;
    std::vector<bool> thirdOk;
    if (compare_ && compareThird_) {
        third.resize(n);
        const auto& s3 = compareThird_->document()->source();
        s3.read(s3.base() + top_ - src.base(), third.data(), n, &thirdOk);
    }
    const uint64_t selB = selectionBegin(), selE = selectionEnd();
    const bool showSel = hasSelection();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    std::map<uint64_t, uint8_t> seen;
    const QColor selColor(0xe6, 0x8a, 0x35, 0x70), hitColor(0xe5, 0xc0, 0x7b, 0x90), diffColor(0xe0, 0x5a, 0x50, 0x60);

    for (int r = 0; r < rows; ++r) {
        const uint64_t rowAddr = top_ + static_cast<uint64_t>(r) * static_cast<uint64_t>(bpr_);
        if (files && rowAddr > size) break;
        const int y = y0 + r * lineH_;
        const int base = y + fm.ascent();
        p.setPen(rowOf(cursor_) == rowAddr ? theme::Accent : theme::surfaces().TextDim);
        p.drawText(charW_ / 2, base, hexText(rowAddr, digits));

        // Fonds : sélection > résultat de recherche > signet > modèle > différence.
        std::vector<QColor> bg(static_cast<size_t>(bpr_));
        for (int c = 0; c < bpr_; ++c) {
            const uint64_t a = rowAddr + static_cast<uint64_t>(c);
            const size_t i = static_cast<size_t>(r * bpr_ + c);
            if (files && a >= size) continue;
            QColor& b = bg[static_cast<size_t>(c)];
            if (showSel && a >= selB && a < selE) b = selColor;
            else if (doc_->isHit(a)) b = hitColor;
            else if (const auto* bm = doc_->bookmarkAt(a)) {
                b = bm->color.isValid() ? bm->color : theme::Accent;
                b.setAlpha(90);
            } else if (const auto* sp = doc_->spanAt(a)) {
                b = QColor::fromRgb(sp->color);
                b.setAlpha(sp->node && sp->node->kind == hex::tpl::Node::Kind::Array ? 45 : 70);
            } else if (compare_ && i < otherOk.size() && ok[i] && (!otherOk[i] || other[i] != buf[i]) &&
                       (i >= thirdOk.size() || !thirdOk[i] || third[i] != buf[i]))
                b = diffColor;
        }
        for (int c = 0; c < bpr_; ++c) {
            const QColor& b = bg[static_cast<size_t>(c)];
            if (!b.isValid()) continue;
            const bool joinNext = c + 1 < bpr_ && bg[static_cast<size_t>(c + 1)] == b;
            const int x = byteX(c);
            const int w = joinNext ? byteX(c + 1) - x : 2 * charW_;
            p.fillRect(x - (c && bg[static_cast<size_t>(c - 1)] == b ? 0 : 2), y, w + (joinNext ? 0 : 2) + (c && bg[static_cast<size_t>(c - 1)] == b ? 0 : 2), lineH_, b);
            p.fillRect(textX + c * charW_, y, charW_, lineH_, b);
        }

        for (int c = 0; c < bpr_; ++c) {
            const uint64_t a = rowAddr + static_cast<uint64_t>(c);
            const size_t i = static_cast<size_t>(r * bpr_ + c);
            const int x = byteX(c);
            const int tx = textX + c * charW_;
            if (a == cursor_) {
                // Curseur : plein dans la colonne active, encadré dans l'autre.
                const QRect hexRect(x - 1, y, 2 * charW_ + 2, lineH_);
                const QRect txtRect(tx, y, charW_, lineH_);
                const QColor cc = hasFocus() ? theme::Accent : theme::surfaces().TextDim;
                if (!textColumn_) {
                    p.fillRect(hexRect, QColor(cc.red(), cc.green(), cc.blue(), 0x90));
                    p.setPen(cc);
                    p.drawRect(txtRect.adjusted(0, 0, -1, -1));
                    if (hasFocus()) p.fillRect(x + (lowNibble_ ? charW_ : 0), y + lineH_ - 2, charW_, 2, theme::surfaces().Text);
                } else {
                    p.fillRect(txtRect, QColor(cc.red(), cc.green(), cc.blue(), 0x90));
                    p.setPen(cc);
                    p.drawRect(hexRect.adjusted(0, 0, -1, -1));
                }
                if (insert_ && hasFocus()) p.fillRect((textColumn_ ? tx : x) - 1, y, 2, lineH_, theme::surfaces().Text);
            }
            if (files && a >= size) continue;
            if (!ok[i]) {
                p.setPen(theme::surfaces().TextFaint);
                p.drawText(x, base, QStringLiteral("??"));
                p.drawText(tx, base, QStringLiteral("·"));
                continue;
            }
            const uint8_t b = buf[i];
            bool changed = doc_->history().modified(a);
            if (!files) {
                auto it = last_.find(a);
                if (it != last_.end() && it->second != b) changedAt_[a] = now;
                seen[a] = b;
                auto ch = changedAt_.find(a);
                changed = changed || (ch != changedAt_.end() && now - ch->second < 1500) || stopChanged_.contains(a);
                if (stopped_) stopBytes_.try_emplace(a, b);
            }
            p.setPen(changed ? theme::code::Changed : byteColor(b));
            p.drawText(x, base, QString::fromLatin1(hex2(b).c_str()));
            p.setPen(changed ? theme::code::Changed : (b >= 0x20 && b < 0x7F ? theme::surfaces().Text : theme::surfaces().TextFaint));
            p.drawText(tx, base, QString(QChar(b >= 0x20 && b < 0x7F ? b : '.')));
        }
    }
    if (!files) {
        last_ = std::move(seen);
        for (auto it = changedAt_.begin(); it != changedAt_.end();) it = now - it->second > 3000 ? changedAt_.erase(it) : std::next(it);
    }
    // Séparateurs de colonnes.
    p.setPen(theme::surfaces().BorderSoft);
    const int sepA = byteX(0) - charW_, sepT = textX - charW_ / 2;
    p.drawLine(sepA, 0, sepA, viewport()->height());
    p.drawLine(sepT, 0, sepT, viewport()->height());
    if (readOnly_) {
        p.setPen(theme::surfaces().TextDim);
        const QString ro = tr("lecture seule");
        p.drawText(viewport()->width() - fm.horizontalAdvance(ro) - charW_, fm.ascent() + 1, ro);
    }
}

HexEditor::Hit HexEditor::hitTest(QPoint pt) const
{
    Hit h;
    const int y0 = lineH_ + kHeaderGap;
    if (pt.y() < y0) return h;
    const int row = (pt.y() - y0) / std::max(1, lineH_);
    const int textX = this->textX();
    const uint64_t rowAddr = top_ + static_cast<uint64_t>(row) * static_cast<uint64_t>(bpr_);
    if (pt.x() >= textX - charW_ / 2) {
        const int c = std::clamp((pt.x() - textX) / std::max(1, charW_), 0, bpr_ - 1);
        h = {true, rowAddr + static_cast<uint64_t>(c), true, false};
    } else if (pt.x() >= byteX(0) - charW_) {
        int c = 0;
        while (c + 1 < bpr_ && pt.x() >= byteX(c + 1) - charW_ / 2) ++c;
        h = {true, rowAddr + static_cast<uint64_t>(c), false, pt.x() >= byteX(c) + charW_};
    } else return h;
    if (fileMode()) h.offset = std::min<uint64_t>(h.offset, doc_->source().size());
    return h;
}

void HexEditor::mousePressEvent(QMouseEvent* e)
{
    if (e->button() != Qt::LeftButton) {
        // Clic droit hors de la sélection : déplace le curseur (menu sur l'octet visé).
        if (e->button() == Qt::RightButton) {
            const Hit h = hitTest(e->position().toPoint());
            if (h.valid && (h.offset < selectionBegin() || h.offset >= selectionEnd())) moveCursor(h.offset, false);
        }
        return;
    }
    const Hit h = hitTest(e->position().toPoint());
    if (!h.valid) return;
    textColumn_ = h.text;
    moveCursor(h.offset, e->modifiers() & Qt::ShiftModifier);
    lowNibble_ = !h.text && h.lowNibble && !hasSelection();
    dragging_ = true;
    viewport()->update();
}

void HexEditor::mouseMoveEvent(QMouseEvent* e)
{
    if (!dragging_) return;
    QPoint pt = e->position().toPoint();
    // Sélection qui sort de la vue : défilement.
    if (pt.y() < lineH_ + kHeaderGap) scrollRows(-1);
    else if (pt.y() > viewport()->height()) scrollRows(1);
    pt.setY(std::clamp(pt.y(), lineH_ + kHeaderGap, viewport()->height() - 1));
    const Hit h = hitTest(pt);
    if (h.valid && h.offset != cursor_) moveCursor(h.offset, true);
}

void HexEditor::mouseReleaseEvent(QMouseEvent*) { dragging_ = false; }

void HexEditor::mouseDoubleClickEvent(QMouseEvent* e)
{
    // Double-clic : sélectionne le champ du modèle ou le signet sous la souris.
    const Hit h = hitTest(e->position().toPoint());
    if (!h.valid) return;
    if (const auto* sp = doc_->spanAt(h.offset)) selectRange(sp->offset, sp->offset + sp->size);
    else if (const auto* bm = doc_->bookmarkAt(h.offset)) selectRange(bm->begin, bm->begin + std::max<uint64_t>(bm->size, 1));
}

void HexEditor::wheelEvent(QWheelEvent* e)
{
    if (e->modifiers() & Qt::ControlModifier) return; // zoom : non géré
    scrollRows(-e->angleDelta().y() / 40);
}

void HexEditor::resizeEvent(QResizeEvent* e)
{
    QAbstractScrollArea::resizeEvent(e);
    fitWidth();
    updateScrollBar();
}

void HexEditor::focusInEvent(QFocusEvent* e)
{
    QAbstractScrollArea::focusInEvent(e);
    emit activated(this);
}

bool HexEditor::event(QEvent* e)
{
    if (e->type() == QEvent::FontChange) {
        charW_ = fontMetrics().horizontalAdvance(QLatin1Char('0'));
        lineH_ = fontMetrics().height();
        fitWidth();
        updateScrollBar();
    }
    if (e->type() == QEvent::ToolTip) {
        auto* he = static_cast<QHelpEvent*>(e);
        const Hit h = hitTest(viewport()->mapFromGlobal(he->globalPos()));
        QString t = h.valid ? tooltipAt(h.offset) : QString();
        if (h.valid && preview_)
            if (const QString preview = preview_(h.offset); !preview.isEmpty())
                t = (t.isEmpty() ? QString() : t.toHtmlEscaped().replace(QLatin1Char('\n'), QLatin1String("<br>")) + QStringLiteral("<hr>")) + preview;
        if (t.isEmpty()) QToolTip::hideText();
        else QToolTip::showText(he->globalPos(), t, this);
        return true;
    }
    return QAbstractScrollArea::event(e);
}

void HexEditor::programStopped()
{
    constexpr size_t kMaxBytes = 1 << 16;
    stopChanged_.clear();
    if (stopBytes_.size() > kMaxBytes) stopBytes_.clear();
    for (auto it = stopBytes_.begin(); it != stopBytes_.end();) {
        // Suite d'octets voisins, lue d'un coup.
        auto end = it;
        uint64_t next = it->first;
        while (end != stopBytes_.end() && end->first == next) ++end, ++next;
        std::vector<uint8_t> now(static_cast<size_t>(next - it->first));
        const size_t got = doc_->source().read(it->first, now.data(), now.size());
        for (size_t i = 0; it != end; ++it, ++i)
            if (i < got && now[i] != it->second) {
                stopChanged_[it->first] = it->second;
                it->second = now[i];
            }
    }
    stopped_ = true;
    viewport()->update();
}

void HexEditor::programRunning()
{
    stopped_ = false;
    stopChanged_.clear();
    viewport()->update();
}

void HexEditor::forgetStops()
{
    stopBytes_.clear();
    programRunning();
}

QString HexEditor::tooltipAt(uint64_t offset) const
{
    QStringList parts;
    if (const auto it = stopChanged_.find(offset); it != stopChanged_.end())
        parts << tr("Avant : %1").arg(QString::fromLatin1(hex2(it->second).c_str()));
    if (const auto* bm = doc_->bookmarkAt(offset))
        parts << tr("Signet : %1").arg(bm->name) + (bm->comment.isEmpty() ? QString() : QStringLiteral("\n") + bm->comment);
    if (const auto* sp = doc_->spanAt(offset)) {
        const auto* n = sp->node;
        QString path = QString::fromStdString(n->name);
        for (const auto* p = n->parent; p; p = p->parent) path = QString::fromStdString(p->name) + (path.startsWith('[') ? "" : ".") + path;
        parts << QStringLiteral("%1 : %2 = %3").arg(path, QString::fromStdString(n->type), QString::fromStdString(n->value))
                     + (n->comment.empty() ? QString() : QStringLiteral("\n") + QString::fromStdString(n->comment));
    }
    return parts.join(QStringLiteral("\n"));
}

void HexEditor::showError(const QString& e)
{
    if (!e.isEmpty()) emit status(e);
}

bool HexEditor::write(uint64_t at, const std::vector<uint8_t>& bytes, bool insertBytes, bool merge)
{
    if (readOnly_) {
        showError(tr("Lecture seule."));
        return false;
    }
    QString err;
    const bool ok = insertBytes ? doc_->insert(at, bytes, &err) : doc_->overwrite(at, bytes, &err, merge);
    if (!ok) showError(err);
    return ok;
}

void HexEditor::typeHex(int d)
{
    if (hasSelection()) {
        selecting_ = false;
        anchor_ = cursor_ = selectionBegin();
    }
    uint8_t b = 0;
    const bool atEnd = fileMode() && cursor_ >= doc_->source().size();
    if (insert_ && !lowNibble_) {
        if (!write(cursor_, {static_cast<uint8_t>(d << 4)}, true)) return;
        lowNibble_ = true;
        viewport()->update();
        return;
    }
    if (!atEnd) {
        std::vector<bool> ok;
        doc_->source().read(cursor_, &b, 1, &ok);
        if (!ok[0]) {
            showError(tr("Mémoire illisible à cet endroit."));
            return;
        }
    }
    b = lowNibble_ ? static_cast<uint8_t>((b & 0xF0) | d) : static_cast<uint8_t>((b & 0x0F) | (d << 4));
    // Deuxième quartet : même annulation que le premier (en insertion, l'octet vient d'être inséré).
    if (!write(cursor_, {b}, false, lowNibble_ && !insert_)) return;
    if (lowNibble_) {
        moveCursor(cursor_ + 1, false);
    } else {
        lowNibble_ = true;
        viewport()->update();
    }
}

void HexEditor::typeChar(uint8_t c)
{
    if (hasSelection()) {
        selecting_ = false;
        anchor_ = cursor_ = selectionBegin();
    }
    if (write(cursor_, {c}, insert_)) moveCursor(cursor_ + 1, false);
}

void HexEditor::keyPressEvent(QKeyEvent* e)
{
    const bool shift = e->modifiers() & Qt::ShiftModifier;
    const bool ctrl = e->modifiers() & Qt::ControlModifier;
    const uint64_t bpr = static_cast<uint64_t>(bpr_);
    const uint64_t page = static_cast<uint64_t>(visibleRows()) * bpr;
    auto back = [&](uint64_t d) { return cursor_ >= d ? cursor_ - d : 0; };
    if (e->matches(QKeySequence::Undo)) return undo();
    if (e->matches(QKeySequence::Redo)) return redo();
    if (e->matches(QKeySequence::Copy)) return copy(textColumn_ ? CopyFormat::Text : CopyFormat::HexSpaced);
    if (e->matches(QKeySequence::Paste)) return paste();
    if (e->matches(QKeySequence::SelectAll)) return selectAll();
    if (e->matches(QKeySequence::Find)) {
        emit findRequested(hasSelection() && selectionEnd() - selectionBegin() <= 64
                               ? QString::fromStdString(formatBytes(selectedBytes(), CopyFormat::HexSpaced))
                               : QString());
        return;
    }
    if (e->matches(QKeySequence::FindNext) || (e->key() == Qt::Key_F3 && !shift)) return emit findNextRequested(false);
    if (e->matches(QKeySequence::FindPrevious) || (e->key() == Qt::Key_F3 && shift)) return emit findNextRequested(true);
    if (ctrl && e->key() == Qt::Key_G) return emit gotoRequested();
    if (ctrl && e->key() == Qt::Key_B) return addBookmarkForSelection();
    switch (e->key()) {
    case Qt::Key_Left:
        if (!shift && lowNibble_) {
            lowNibble_ = false;
            viewport()->update();
            return;
        }
        return moveCursor(back(1), shift);
    case Qt::Key_Right: return moveCursor(cursor_ + 1, shift);
    case Qt::Key_Up: return moveCursor(back(bpr), shift);
    case Qt::Key_Down: return moveCursor(cursor_ + bpr, shift);
    case Qt::Key_PageUp:
        top_ = top_ >= page ? top_ - page : 0;
        return moveCursor(back(page), shift);
    case Qt::Key_PageDown:
        top_ += page;
        return moveCursor(cursor_ + page, shift);
    case Qt::Key_Home:
        return moveCursor(ctrl ? doc_->source().base() : rowOf(cursor_), shift);
    case Qt::Key_End:
        if (ctrl && fileMode()) return moveCursor(doc_->source().size(), shift);
        return moveCursor(rowOf(cursor_) + bpr - 1, shift);
    case Qt::Key_Tab:
    case Qt::Key_Backtab:
        textColumn_ = !textColumn_;
        lowNibble_ = false;
        viewport()->update();
        return;
    case Qt::Key_Insert: return setInsertMode(!insert_);
    case Qt::Key_Delete: return deleteSelection();
    case Qt::Key_Backspace:
        if (!fileMode()) return;
        if (hasSelection()) return deleteSelection();
        if (cursor_ > 0) {
            QString err;
            if (readOnly_) return showError(tr("Lecture seule."));
            if (doc_->erase(cursor_ - 1, 1, &err)) moveCursor(cursor_ - 1, false);
            else showError(err);
        }
        return;
    case Qt::Key_Escape:
        selecting_ = false;
        anchor_ = cursor_;
        emit selectionChanged();
        viewport()->update();
        return;
    default: break;
    }
    const QString t = e->text();
    if (!ctrl && t.size() == 1 && t[0].unicode() >= 0x20 && t[0].unicode() < 0x7F) {
        if (textColumn_) return typeChar(static_cast<uint8_t>(t[0].unicode()));
        bool ok = false;
        const int d = t.toInt(&ok, 16);
        if (ok) return typeHex(d);
    }
    QAbstractScrollArea::keyPressEvent(e);
}

void HexEditor::undo()
{
    std::string err;
    if (auto at = doc_->history().undo(&err)) gotoOffset(*at);
    else if (!err.empty()) showError(QString::fromStdString(err));
}

void HexEditor::redo()
{
    std::string err;
    if (auto at = doc_->history().redo(&err)) gotoOffset(*at);
    else if (!err.empty()) showError(QString::fromStdString(err));
}

void HexEditor::copy(CopyFormat format)
{
    if (tooLarge()) return;
    const auto bytes = selectedBytes();
    if (bytes.empty()) return;
    const std::string s = formatBytes(bytes, format);
    QApplication::clipboard()->setText(format == CopyFormat::Text ? QString::fromLatin1(s.data(), static_cast<int>(s.size()))
                                                                  : QString::fromStdString(s));
    emit status(tr("%n octet(s) copié(s).", nullptr, static_cast<int>(bytes.size())));
}

void HexEditor::paste()
{
    const QString text = QApplication::clipboard()->text();
    if (text.isEmpty()) return;
    std::vector<uint8_t> bytes;
    if (!textColumn_)
        if (auto b = parseHexBytes(text.toStdString())) bytes = *b;
    if (bytes.empty()) {
        const QByteArray raw = text.toUtf8();
        bytes.assign(raw.begin(), raw.end());
    }
    const uint64_t at = selectionBegin();
    // Sélection en mode insertion : remplacée par le texte collé.
    if (insert_ && hasSelection()) {
        QString err;
        doc_->history().beginGroup();
        const bool ok = doc_->erase(at, selectionEnd() - at, &err) && doc_->insert(at, bytes, &err);
        doc_->history().endGroup();
        if (!ok) return showError(err);
    } else if (!write(at, bytes, insert_)) return;
    moveCursor(at + bytes.size(), false);
    emit status(tr("%n octet(s) collé(s).", nullptr, static_cast<int>(bytes.size())));
}

void HexEditor::selectAll()
{
    if (fileMode()) {
        if (!doc_->source().size()) return;
        anchor_ = 0;
        selecting_ = true;
        cursor_ = doc_->source().size() - 1;
    } else {
        // Mémoire : la région qui contient le curseur.
        for (const auto& r : doc_->source().ranges())
            if (cursor_ >= r.begin && cursor_ < r.end) {
                anchor_ = r.begin;
                cursor_ = r.end - 1;
                selecting_ = true;
            }
    }
    emit cursorChanged(cursor_);
    emit selectionChanged();
    viewport()->update();
}

void HexEditor::deleteSelection()
{
    if (!fileMode()) return showError(tr("La mémoire d'un processus a une taille fixe : utilisez Remplir."));
    if (readOnly_) return showError(tr("Lecture seule."));
    const uint64_t b = selectionBegin(), len = selectionEnd() - b;
    if (b >= doc_->source().size()) return;
    QString err;
    if (!doc_->erase(b, std::min<uint64_t>(len, doc_->source().size() - b), &err)) return showError(err);
    moveCursor(b, false);
}

void HexEditor::fillSelection()
{
    const uint64_t b = selectionBegin(), len = selectionEnd() - b;
    if (len > (64u << 20)) return showError(tr("Sélection trop grande (%1 Mio au plus).").arg(64));
    bool ok = false;
    const QString text = QInputDialog::getText(this, tr("Remplir la sélection"),
                                               tr("Octets répétés sur %n octet(s) (hexa, ex. 90 ou DE AD BE EF) :", nullptr,
                                                  static_cast<int>(selectionEnd() - selectionBegin())),
                                               QLineEdit::Normal, QStringLiteral("00"), &ok);
    if (!ok) return;
    auto pat = parseHexBytes(text.toStdString());
    if (!pat) return showError(tr("Octets hexa attendus."));
    std::vector<uint8_t> out(static_cast<size_t>(len));
    for (size_t i = 0; i < out.size(); ++i) out[i] = (*pat)[i % pat->size()];
    write(b, out, false);
}

void HexEditor::previewXor()
{
    const uint64_t length = selectionEnd() - selectionBegin();
    const auto sample = doc_->read(selectionBegin(), static_cast<size_t>(std::min<uint64_t>(length, 4096)));
    if (sample.empty())
        return showError(tr("Lecture impossible en %1.").arg(QString::fromStdString(cm::hexAddress(selectionBegin()))));

    QDialog dialog(this);
    dialog.setWindowTitle(tr("Aperçu XOR"));
    auto* layout = new QFormLayout(&dialog);
    auto* keyEdit = new QLineEdit;
    auto* format = new QComboBox;
    format->addItems({tr("Texte (UTF-8)"), tr("Hexa")});
    layout->addRow(tr("Clé répétée :"), keyEdit);
    layout->addRow(tr("Format de la clé :"), format);
    auto* result = new QPlainTextEdit;
    result->setFont(monospaceFont());
    result->setReadOnly(true);
    layout->addRow(tr("Résultat ASCII :"), result);
    auto* info = new QLabel;
    layout->addRow(info);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    layout->addRow(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

    auto refresh = [&] {
        QByteArray key = keyEdit->text().toUtf8();
        if (key.isEmpty()) {
            result->clear();
            info->setText(tr("Saisissez une clé."));
            return;
        }
        if (format->currentIndex() == 1) {
            const auto parsed = parseHexBytes(key.toStdString());
            if (!parsed) {
                result->clear();
                info->setText(tr("Octets hexa attendus."));
                return;
            }
            key = QByteArray(reinterpret_cast<const char*>(parsed->data()), static_cast<qsizetype>(parsed->size()));
        }
        QByteArray ascii;
        ascii.reserve(static_cast<qsizetype>(sample.size()));
        for (size_t i = 0; i < sample.size(); ++i) {
            const auto byte = sample[i] ^ static_cast<uint8_t>(key[i % key.size()]);
            ascii.append(byte >= 32 && byte < 127 ? static_cast<char>(byte) : '.');
        }
        result->setPlainText(QString::fromLatin1(ascii));
        info->setText(tr("%1 / %2 octets affichés · point pour un octet non imprimable")
                          .arg(sample.size()).arg(length));
    };
    connect(keyEdit, &QLineEdit::textChanged, &dialog, refresh);
    connect(format, &QComboBox::currentIndexChanged, &dialog, refresh);
    refresh();
    dialog.resize(520, dialog.sizeHint().height());
    dialog.exec();
}

// Opérations sur la sélection (comme les « opérations binaires » de 010 Editor et le permuteur d'ImHex).
void HexEditor::transformSelection()
{
    if (tooLarge()) return;
    QDialog dlg(this);
    dlg.setWindowTitle(tr("Opérations sur la sélection"));
    auto* form = new QFormLayout(&dlg);
    auto* op = new QComboBox;
    const QStringList ops = {tr("XOR"), tr("AND"), tr("OR"), tr("Addition"), tr("Soustraction"), tr("NOT (inverser les bits)"),
                             tr("Rotation à gauche (bits)"), tr("Rotation à droite (bits)"), tr("Inverser l'ordre des octets"),
                             tr("Permuter par 2 octets"), tr("Permuter par 4 octets"), tr("Permuter par 8 octets")};
    op->addItems(ops);
    auto* operand = new QLineEdit(QStringLiteral("FF"));
    operand->setToolTip(tr("Opérande hexa ; plusieurs octets : appliqués en boucle (clé XOR)."));
    form->addRow(tr("Opération :"), op);
    form->addRow(tr("Opérande :"), operand);
    auto* bb = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    form->addRow(bb);
    connect(bb, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(bb, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    connect(op, &QComboBox::currentIndexChanged, operand, [op, operand](int i) { operand->setEnabled(i <= 4 || i == 6 || i == 7); });
    if (dlg.exec() != QDialog::Accepted) return;
    auto bytes = selectedBytes();
    if (bytes.empty()) return;
    const int o = op->currentIndex();
    std::vector<uint8_t> key{0};
    if (operand->isEnabled()) {
        auto k = parseHexBytes(operand->text().toStdString());
        if (!k) return showError(tr("Opérande hexa attendu."));
        key = *k;
    }
    const size_t n = bytes.size();
    auto k = [&](size_t i) { return key[i % key.size()]; };
    switch (o) {
    case 0: for (size_t i = 0; i < n; ++i) bytes[i] ^= k(i); break;
    case 1: for (size_t i = 0; i < n; ++i) bytes[i] &= k(i); break;
    case 2: for (size_t i = 0; i < n; ++i) bytes[i] |= k(i); break;
    case 3: for (size_t i = 0; i < n; ++i) bytes[i] = static_cast<uint8_t>(bytes[i] + k(i)); break;
    case 4: for (size_t i = 0; i < n; ++i) bytes[i] = static_cast<uint8_t>(bytes[i] - k(i)); break;
    case 5: for (auto& b : bytes) b = static_cast<uint8_t>(~b); break;
    case 6:
    case 7:
        for (size_t i = 0; i < n; ++i) {
            const int s = k(i) & 7;
            bytes[i] = o == 6 ? static_cast<uint8_t>((bytes[i] << s) | (bytes[i] >> ((8 - s) & 7)))
                              : static_cast<uint8_t>((bytes[i] >> s) | (bytes[i] << ((8 - s) & 7)));
        }
        break;
    case 8: std::reverse(bytes.begin(), bytes.end()); break;
    default: {
        const size_t w = o == 9 ? 2 : o == 10 ? 4 : 8;
        for (size_t i = 0; i + w <= n; i += w) std::reverse(bytes.begin() + static_cast<std::ptrdiff_t>(i), bytes.begin() + static_cast<std::ptrdiff_t>(i + w));
        break;
    }
    }
    write(selectionBegin(), bytes, false);
}

void HexEditor::insertBytesDialog()
{
    if (!fileMode()) return showError(tr("La mémoire d'un processus a une taille fixe."));
    bool ok = false;
    const QString text = QInputDialog::getText(this, tr("Insérer des octets"),
                                               tr("Octets à insérer (hexa), ou nombre d'octets nuls (ex. 16 ou #256) :"),
                                               QLineEdit::Normal, QString(), &ok);
    if (!ok || text.trimmed().isEmpty()) return;
    std::vector<uint8_t> bytes;
    const QString t = text.trimmed();
    if (t.startsWith('#')) bytes.assign(t.mid(1).toULongLong(), 0);
    else if (auto b = parseHexBytes(t.toStdString())) bytes = *b;
    else return showError(tr("Octets hexa attendus."));
    if (bytes.size() > (64u << 20)) return showError(tr("64 Mio au plus."));
    write(cursor_, bytes, true);
}

void HexEditor::addBookmarkForSelection()
{
    bool ok = false;
    const uint64_t b = selectionBegin(), len = selectionEnd() - b;
    const QString name = QInputDialog::getText(this, tr("Nouveau signet"), tr("Nom du signet (%n octet(s)) :", nullptr, static_cast<int>(std::min<uint64_t>(len, INT_MAX))),
                                               QLineEdit::Normal, tr("Signet %1").arg(doc_->bookmarks().size() + 1), &ok);
    if (!ok) return;
    static const QColor palette[] = {QColor(0xe6, 0x8a, 0x35), QColor(0x4f, 0xa3, 0xe0), QColor(0x7c, 0xc3, 0x6a), QColor(0xc6, 0x78, 0xdd),
                                     QColor(0xe5, 0xc0, 0x7b), QColor(0x56, 0xb6, 0xc2)};
    HexDocument::Bookmark bm;
    bm.begin = b;
    bm.size = len;
    bm.name = name;
    bm.color = palette[doc_->bookmarks().size() % 6];
    doc_->addBookmark(bm);
}

void HexEditor::exportSelection()
{
    const uint64_t begin = selectionBegin();
    const uint64_t end = fileMode() ? std::min(selectionEnd(), doc_->source().size()) : selectionEnd();
    if (begin >= end) return;
    const QString path = QFileDialog::getSaveFileName(this, tr("Exporter la sélection"),
                                                      QStringLiteral("%1.bin").arg(hexText(selectionBegin(), 1)));
    if (path.isEmpty()) return;
    QString error;
    if (exportRange(path, begin, end, &error)) emit status(tr("%1 octet(s) exporté(s).").arg(end - begin));
    else showError(error);
}

bool HexEditor::exportRange(const QString& path, uint64_t begin, uint64_t end, QString* error)
{
    // Par blocs : la sélection peut dépasser la mémoire. QSaveFile : arrêté, rien n'est remplacé (et exporter
    // sur le fichier ouvert ne le détruit pas pendant qu'on le lit).
    QSaveFile f(path);
    bool ok = f.open(QIODevice::WriteOnly);
    const auto progress = modalProgress(this, tr("Exportation…"));
    for (uint64_t at = begin; ok && at < end;) {
        const auto block = doc_->read(at, static_cast<size_t>(std::min<uint64_t>(4 << 20, end - at)));
        if (block.empty()) {
            *error = tr("Lecture impossible en %1.").arg(QString::fromStdString(cm::hexAddress(at)));
            return false;
        }
        ok = f.write(reinterpret_cast<const char*>(block.data()), static_cast<qint64>(block.size())) == static_cast<qint64>(block.size());
        at += block.size();
        if (!progress(static_cast<double>(at - begin) / static_cast<double>(end - begin))) return false;
    }
    if (ok && f.commit()) return true;
    *error = tr("Impossible d'écrire le fichier.");
    return false;
}

void HexEditor::contextMenuEvent(QContextMenuEvent* e)
{
    QMenu m(this);
    const uint64_t a = cursor_;
    const bool memory = !fileMode();
    const bool writable = !readOnly_;
    auto* undoA = m.addAction(icon("undo"), tr("Annuler"), QKeySequence::Undo, this, &HexEditor::undo);
    undoA->setEnabled(doc_->history().canUndo());
    auto* redoA = m.addAction(icon("redo"), tr("Rétablir"), QKeySequence::Redo, this, &HexEditor::redo);
    redoA->setEnabled(doc_->history().canRedo());
    m.addSeparator();
    auto* cp = m.addMenu(icon("copy"), tr("Copier comme"));
    const std::pair<CopyFormat, QString> formats[] = {
        {CopyFormat::HexSpaced, tr("Hexa (DE AD BE EF)")}, {CopyFormat::Hex, tr("Hexa compact (DEADBEEF)")},
        {CopyFormat::Text, tr("Texte")},                   {CopyFormat::CArray, tr("Tableau C")},
        {CopyFormat::Python, tr("Python (bytes)")},        {CopyFormat::Rust, tr("Rust")},
        {CopyFormat::Java, tr("Java")},                    {CopyFormat::Base64, tr("Base64")}};
    for (const auto& [f, label] : formats) cp->addAction(label, this, [this, f] { copy(f); });
    m.addAction(tr("Copier l'adresse"), this, [a, memory] {
        QApplication::clipboard()->setText(memory ? QString::fromStdString(cm::hexAddress(a)) : QStringLiteral("0x%1").arg(hexText(a, 1)));
    });
    m.addAction(tr("Coller"), QKeySequence::Paste, this, &HexEditor::paste)->setEnabled(writable);
    m.addAction(tr("Tout sélectionner"), QKeySequence::SelectAll, this, &HexEditor::selectAll);
    m.addSeparator();
    m.addAction(tr("Remplir la sélection…"), this, &HexEditor::fillSelection)->setEnabled(writable);
    m.addAction(tr("Aperçu XOR…"), this, &HexEditor::previewXor);
    m.addAction(tr("Opérations sur la sélection…"), this, &HexEditor::transformSelection)->setEnabled(writable);
    if (!memory) {
        m.addAction(tr("Insérer des octets…"), this, &HexEditor::insertBytesDialog)->setEnabled(writable);
        m.addAction(tr("Supprimer la sélection"), QKeySequence::Delete, this, &HexEditor::deleteSelection)->setEnabled(writable);
        auto* ins = m.addAction(tr("Mode insertion"), QKeySequence(Qt::Key_Insert), this, [this](bool on) { setInsertMode(on); });
        ins->setCheckable(true);
        ins->setChecked(insert_);
        ins->setEnabled(writable);
    }
    m.addSeparator();
    m.addAction(icon("bookmark"), tr("Ajouter un signet…"), QKeySequence(Qt::CTRL | Qt::Key_B), this, &HexEditor::addBookmarkForSelection);
    m.addAction(icon("search"), tr("Rechercher la sélection"), this, [this] {
        emit findRequested(QString::fromStdString(formatBytes(selectedBytes(), CopyFormat::HexSpaced)));
    })->setEnabled(selectionEnd() - selectionBegin() <= 256);
    m.addAction(tr("Aller à…"), QKeySequence(Qt::CTRL | Qt::Key_G), this, [this] { emit gotoRequested(); });
    m.addSeparator();
    m.addAction(tr("Exporter la sélection…"), this, &HexEditor::exportSelection);
    m.addAction(tr("Ouvrir la sélection comme document"), this, [this] {
        if (tooLarge()) return;
        const auto bytes = selectedBytes();
        if (bytes.empty()) return;
        emit openAsDocument(QStringLiteral("%1-%2.bin").arg(doc_->name()).arg(hexText(selectionBegin(), 1)),
                            QByteArray(reinterpret_cast<const char*>(bytes.data()), static_cast<qsizetype>(bytes.size())));
    });
    if (memory) {
        m.addSeparator();
        auto* add = m.addMenu(tr("Ajouter l'adresse à la table"));
        for (auto t : {cm::ValueType::Byte, cm::ValueType::Int16, cm::ValueType::Int32, cm::ValueType::Int64, cm::ValueType::Float,
                       cm::ValueType::Double})
            add->addAction(QString::fromUtf8(cm::valueTypeLabel(t)), this, [this, a, t] { emit addToTable(a, t); });
        m.addAction(tr("Qu'est-ce qui écrit à cette adresse ?"), this, [this, a] { emit watch(a, 4, cm::WatchKind::Write); });
        m.addAction(tr("Qu'est-ce qui accède à cette adresse ?"), this, [this, a] { emit watch(a, 4, cm::WatchKind::Access); });
        m.addAction(icon("struct"), tr("Disséquer comme une structure"), this, [this, a] { emit dissect(a); });
        m.addAction(tr("Point d'arrêt à l'écriture (4 octets)"), this, [this, a] { emit dataBreakpoint(a, cm::WatchKind::Write); });
        m.addAction(tr("Point d'arrêt à l'accès (4 octets)"), this, [this, a] { emit dataBreakpoint(a, cm::WatchKind::Access); });
        m.addAction(icon("cpu"), tr("Désassembler ici"), this, [this, a] { emit showCode(a); });
        m.addAction(icon("lab"), tr("Étudier ces octets dans le Labo"), this, [this, a] {
            const uint64_t size = selectionEnd() - selectionBegin(); // un seul octet : 16 à partir du curseur
            emit labBytes(size > 1 ? selectionBegin() : a, size > 1 ? int(std::min<uint64_t>(size, 1024)) : 16);
        });
    }
    m.exec(e->globalPos());
}
