#include "historytool.h"

#include "cheattable.h"
#include "expression.hpp"
#include "process.hpp"
#include "theme.h"
#include "workspace.h"

#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QListWidget>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPushButton>
#include <QSplitter>
#include <QTableWidget>
#include <QTime>
#include <QToolTip>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>

using namespace cm;

namespace {

constexpr int MaxSamples = 200000; // par série : au-delà, les plus anciens sont retirés

QString formatNumber(double v, ValueType t)
{
    if (isFloating(t)) return QString::number(v, 'g', 7);
    return QString::number(static_cast<qint64>(v));
}

QString formatTime(qint64 ms)
{
    return QStringLiteral("%1:%2.%3")
        .arg(ms / 60000, 2, 10, QLatin1Char('0'))
        .arg(ms / 1000 % 60, 2, 10, QLatin1Char('0'))
        .arg(ms % 1000, 3, 10, QLatin1Char('0'));
}

const QColor Palette[] = {theme::Accent, theme::code::Call, theme::Good, theme::code::Patch, theme::Bad, QColor(0xd8, 0xc0, 0x5a)};

} // namespace

// Tracé en escalier des séries visibles sur une fenêtre de temps glissante, échelle commune.
class HistoryChart : public QWidget {
public:
    explicit HistoryChart(const QList<HistorySeries>& series, QWidget* parent = nullptr) : QWidget(parent), series_(series)
    {
        setMinimumHeight(120);
        setMouseTracking(true);
    }
    void setNow(qint64 now) { now_ = now; }
    void setWindow(qint64 ms) { window_ = ms; }

protected:
    void paintEvent(QPaintEvent*) override
    {
        QPainter p(this);
        p.fillRect(rect(), theme::surfaces().Panel);
        const QRect plot = plotRect();
        p.setPen(theme::surfaces().BorderSoft);
        p.drawRect(plot);
        const qint64 t1 = now_, t0 = window_ > 0 ? std::max<qint64>(0, now_ - window_) : 0;
        double lo = 0, hi = 0;
        if (!range(t0, t1, lo, hi)) {
            p.setPen(theme::surfaces().TextDim);
            p.drawText(plot, Qt::AlignCenter, tr("Clic droit sur une valeur de la table › « Historique de la valeur »"));
            return;
        }
        if (hi - lo < 1e-9) { lo -= 1; hi += 1; }
        const double pad = (hi - lo) * 0.08;
        lo -= pad;
        hi += pad;
        auto X = [&](qint64 t) { return plot.left() + (t1 == t0 ? 0.0 : double(t - t0) / double(t1 - t0) * plot.width()); };
        auto Y = [&](double v) { return plot.bottom() - (v - lo) / (hi - lo) * plot.height(); };
        // Graduations : 4 valeurs, temps aux bords.
        p.setFont(theme::monospaceFont());
        const QFontMetrics fm(p.font());
        for (int i = 0; i <= 4; ++i) {
            const double v = lo + (hi - lo) * i / 4;
            const int y = int(Y(v));
            p.setPen(QColor(theme::surfaces().BorderSoft.red(), theme::surfaces().BorderSoft.green(), theme::surfaces().BorderSoft.blue(), 120));
            p.drawLine(plot.left(), y, plot.right(), y);
            p.setPen(theme::surfaces().TextFaint);
            p.drawText(QRect(0, y - fm.height() / 2, plot.left() - 6, fm.height()), Qt::AlignRight | Qt::AlignVCenter,
                       QString::number(v, 'g', 6));
        }
        p.drawText(QRect(plot.left(), plot.bottom() + 2, 200, fm.height()), Qt::AlignLeft, formatTime(t0));
        p.drawText(QRect(plot.right() - 200, plot.bottom() + 2, 200, fm.height()), Qt::AlignRight, formatTime(t1));
        p.setRenderHint(QPainter::Antialiasing);
        p.setClipRect(plot.adjusted(1, 1, 0, 0));
        for (const HistorySeries& s : series_) {
            if (!s.visible || s.samples.isEmpty()) continue;
            QPainterPath path;
            // Dernière valeur connue au début de la fenêtre, puis un palier par changement.
            auto it = std::upper_bound(s.samples.begin(), s.samples.end(), t0, [](qint64 t, const auto& x) { return t < x.ms; });
            double v = it == s.samples.begin() ? it->value : std::prev(it)->value;
            qint64 t = it == s.samples.begin() ? it->ms : t0;
            path.moveTo(X(t), Y(v));
            for (; it != s.samples.end() && it->ms <= t1; ++it) {
                path.lineTo(X(it->ms), Y(v));
                v = it->value;
                path.lineTo(X(it->ms), Y(v));
            }
            path.lineTo(X(t1), Y(v));
            p.setPen(QPen(s.color, 1.6));
            p.drawPath(path);
        }
        if (hoverX_ >= plot.left() && hoverX_ <= plot.right()) {
            p.setPen(QPen(theme::surfaces().TextFaint, 1, Qt::DashLine));
            p.drawLine(hoverX_, plot.top(), hoverX_, plot.bottom());
        }
    }
    void mouseMoveEvent(QMouseEvent* e) override
    {
        const QRect plot = plotRect();
        hoverX_ = e->position().toPoint().x();
        update();
        if (!plot.contains(e->position().toPoint())) return;
        const qint64 t1 = now_, t0 = window_ > 0 ? std::max<qint64>(0, now_ - window_) : 0;
        const qint64 t = t0 + qint64(double(hoverX_ - plot.left()) / plot.width() * double(t1 - t0));
        QString tip = formatTime(t);
        for (const HistorySeries& s : series_) {
            if (!s.visible || s.samples.isEmpty()) continue;
            auto it = std::upper_bound(s.samples.begin(), s.samples.end(), t, [](qint64 x, const auto& y) { return x < y.ms; });
            if (it == s.samples.begin()) continue;
            tip += QStringLiteral("\n%1 : %2").arg(s.description, formatNumber(std::prev(it)->value, s.type));
        }
        QToolTip::showText(e->globalPosition().toPoint(), tip, this);
    }
    void leaveEvent(QEvent*) override
    {
        hoverX_ = -1;
        update();
    }

private:
    QRect plotRect() const { return rect().adjusted(70, 10, -12, -22); }
    bool range(qint64 t0, qint64 t1, double& lo, double& hi) const
    {
        bool any = false;
        for (const HistorySeries& s : series_) {
            if (!s.visible || s.samples.isEmpty()) continue;
            auto it = std::upper_bound(s.samples.begin(), s.samples.end(), t0, [](qint64 t, const auto& x) { return t < x.ms; });
            if (it != s.samples.begin()) --it;
            for (; it != s.samples.end() && it->ms <= t1; ++it) {
                if (!any) lo = hi = it->value;
                lo = std::min(lo, it->value);
                hi = std::max(hi, it->value);
                any = true;
            }
        }
        return any;
    }
    const QList<HistorySeries>& series_;
    qint64 now_ = 0, window_ = 30000;
    int hoverX_ = -1;
};

HistoryTool::HistoryTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(4, 4, 4, 4);
    auto* bar = new QHBoxLayout;
    interval_ = new QComboBox;
    for (int ms : {20, 50, 100, 250, 1000}) interval_->addItem(tr("Relevé : %1 ms").arg(ms), ms);
    interval_->setCurrentIndex(1);
    window_ = new QComboBox;
    window_->addItem(tr("10 s"), 10000);
    window_->addItem(tr("30 s"), 30000);
    window_->addItem(tr("1 min"), 60000);
    window_->addItem(tr("5 min"), 300000);
    window_->addItem(tr("Tout"), 0);
    window_->setCurrentIndex(1);
    pause_ = new QPushButton(theme::icon("pause"), tr("Suspendre"));
    pause_->setCheckable(true);
    auto* clearBtn = new QPushButton(tr("Effacer"));
    auto* removeBtn = new QPushButton(tr("Retirer la série"));
    bar->addWidget(interval_);
    bar->addWidget(window_);
    bar->addWidget(pause_);
    bar->addStretch();
    bar->addWidget(removeBtn);
    bar->addWidget(clearBtn);
    lay->addLayout(bar);

    auto* split = new QSplitter(Qt::Horizontal);
    list_ = new QListWidget;
    list_->setMaximumWidth(260);
    chart_ = new HistoryChart(series_);
    auto* right = new QSplitter(Qt::Vertical);
    changes_ = new QTableWidget(0, 4);
    changes_->setHorizontalHeaderLabels({tr("Temps"), tr("Valeur"), tr("Écart"), tr("Depuis le précédent")});
    changes_->horizontalHeader()->setStretchLastSection(true);
    changes_->verticalHeader()->hide();
    changes_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    changes_->setSelectionBehavior(QAbstractItemView::SelectRows);
    changes_->setFont(theme::monospaceFont());
    right->addWidget(chart_);
    right->addWidget(changes_);
    right->setStretchFactor(0, 3);
    right->setStretchFactor(1, 2);
    split->addWidget(list_);
    split->addWidget(right);
    split->setStretchFactor(1, 1);
    lay->addWidget(split, 1);

    connect(&timer_, &QTimer::timeout, this, &HistoryTool::sample);
    connect(interval_, &QComboBox::currentIndexChanged, this, [this] { timer_.setInterval(interval_->currentData().toInt()); });
    connect(window_, &QComboBox::currentIndexChanged, this, [this] {
        chart_->setWindow(window_->currentData().toLongLong());
        chart_->update();
    });
    connect(pause_, &QPushButton::toggled, this, [this](bool on) {
        pause_->setText(on ? tr("Reprendre") : tr("Suspendre"));
        pausedAt_ = on ? clock_.elapsed() : -1;
    });
    connect(clearBtn, &QPushButton::clicked, this, &HistoryTool::clear);
    connect(removeBtn, &QPushButton::clicked, this, &HistoryTool::removeCurrent);
    connect(list_, &QListWidget::itemChanged, this, [this](QListWidgetItem* it) {
        const int i = list_->row(it);
        if (i >= 0 && i < series_.size()) series_[i].visible = it->checkState() == Qt::Checked;
        chart_->update();
    });
    connect(list_, &QListWidget::currentRowChanged, this, [this] { refreshChanges(); });
    connect(&ws_, &Workspace::historyRequested, this, [this](const QString& d, const QString& a, int t, int s) {
        addSeries(d, a, static_cast<ValueType>(t), static_cast<Sign>(s));
    });
    timer_.setInterval(interval_->currentData().toInt());
    clock_.start();
}

void HistoryTool::addSeries(const QString& description, const QString& address, ValueType type, Sign sign)
{
    for (int i = 0; i < series_.size(); ++i)
        if (series_[i].address == address && series_[i].type == type) {
            list_->setCurrentRow(i);
            return;
        }
    HistorySeries s;
    s.description = description;
    s.address = address;
    s.type = type;
    s.sign = sign;
    s.color = Palette[series_.size() % std::size(Palette)];
    series_.append(s);
    if (!timer_.isActive()) timer_.start();
    refreshList();
    list_->setCurrentRow(int(series_.size()) - 1);
    sample();
}

void HistoryTool::sample()
{
    if (series_.isEmpty()) {
        timer_.stop();
        return;
    }
    const qint64 now = pausedAt_ >= 0 ? pausedAt_ : clock_.elapsed();
    if (pausedAt_ < 0 && ws_.isOpen()) {
        Process& proc = ws_.process();
        bool listChanged = false;
        for (HistorySeries& s : series_) {
            bool ok = false;
            double v = 0;
            if (auto a = evaluateAddress(&proc, s.address.toStdString())) {
                uint8_t buf[8] = {};
                const size_t n = fixedSize(s.type);
                if (n && n <= 8 && proc.readExact(*a, buf, n)) {
                    v = numericValue(s.type, s.sign, buf);
                    ok = true;
                }
            }
            listChanged |= ok != s.readable;
            s.readable = ok;
            if (!ok) continue;
            if (s.samples.isEmpty() || s.samples.back().value != v) {
                s.samples.append({now, v});
                if (s.samples.size() > MaxSamples) s.samples.remove(0, s.samples.size() - MaxSamples);
            }
        }
        if (listChanged) refreshList();
    }
    chart_->setNow(now);
    chart_->update();
    refreshChanges();
}

void HistoryTool::refreshList()
{
    QSignalBlocker block(list_);
    const int cur = list_->currentRow();
    list_->clear();
    for (const HistorySeries& s : std::as_const(series_)) {
        QPixmap sw(12, 12);
        sw.fill(s.color);
        auto* it = new QListWidgetItem(QIcon(sw), s.description + (s.readable ? QString() : tr("  (illisible)")));
        it->setToolTip(s.address);
        it->setFlags(it->flags() | Qt::ItemIsUserCheckable);
        it->setCheckState(s.visible ? Qt::Checked : Qt::Unchecked);
        list_->addItem(it);
    }
    list_->setCurrentRow(std::min(cur, int(series_.size()) - 1));
}

void HistoryTool::refreshChanges()
{
    const int i = list_->currentRow();
    if (i < 0 || i >= series_.size()) {
        changes_->setRowCount(0);
        changesShown_ = -1;
        return;
    }
    const HistorySeries& s = series_[i];
    if (changesShown_ == i && changesCount_ == s.samples.size()) return;
    changesShown_ = i;
    changesCount_ = int(s.samples.size());
    // Les plus récents en haut, au plus 2000 lignes.
    const int n = std::min<int>(int(s.samples.size()), 2000);
    changes_->setRowCount(n);
    for (int r = 0; r < n; ++r) {
        const int k = int(s.samples.size()) - 1 - r;
        const auto& x = s.samples[k];
        auto set = [&](int c, const QString& t, const QColor& col = {}) {
            auto* it = new QTableWidgetItem(t);
            if (col.isValid()) it->setForeground(col);
            changes_->setItem(r, c, it);
        };
        set(0, formatTime(x.ms));
        set(1, formatNumber(x.value, s.type));
        if (k > 0) {
            const double d = x.value - s.samples[k - 1].value;
            set(2, (d > 0 ? QStringLiteral("+") : QString()) + formatNumber(d, s.type), d > 0 ? theme::Good : theme::Bad);
            set(3, QStringLiteral("%1 ms").arg(x.ms - s.samples[k - 1].ms));
        } else {
            set(2, QString());
            set(3, QString());
        }
    }
}

void HistoryTool::clear()
{
    for (HistorySeries& s : series_) s.samples.clear();
    clock_.restart();
    if (pausedAt_ >= 0) pausedAt_ = 0;
    changesShown_ = -1;
    sample();
}

void HistoryTool::removeCurrent()
{
    const int i = list_->currentRow();
    if (i < 0 || i >= series_.size()) return;
    series_.removeAt(i);
    changesShown_ = -1;
    refreshList();
    sample();
    chart_->update();
}

QWidget* createHistoryTool(Workspace& ws) { return new HistoryTool(ws); }
