// Outils de triche.
#include "cheattools.h"

#include "cheattable.h"
#include "expression.hpp"
#include "process.hpp"
#include "scanresultsmodel.h"
#include "scripteditor.h"
#include "speedhack.hpp"
#include "theme.h"
#include "emptyhint.h"
#include "types.hpp"
#include "workspace.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDoubleSpinBox>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMenu>
#include <QMessageBox>
#include <QProgressBar>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QSplitter>
#include <QTableView>
#include <QToolButton>
#include <QVBoxLayout>
#include <QThread>
#include <QtConcurrent>

using namespace cm;

namespace {
constexpr size_t kMaxDisplayedResults = 5000;

QWidget* stripBar(QHBoxLayout*& l)
{
    auto* w = new QWidget;
    w->setObjectName("ToolBarStrip");
    w->setAttribute(Qt::WA_StyledBackground);
    l = new QHBoxLayout(w);
    l->setContentsMargins(8, 4, 6, 4);
    l->setSpacing(6);
    return w;
}

QToolButton* toolButton(const QString& icon, const QString& text)
{
    auto* b = new QToolButton;
    b->setIcon(theme::icon(icon));
    b->setText(text);
    b->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    return b;
}
} // namespace

// ====================================================================== Recherche de valeurs

ScannerTool::ScannerTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    results_ = new ScanResultsModel(ws.process(), this);
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);

    QHBoxLayout* bar = nullptr;
    lay->addWidget(stripBar(bar));
    foundLabel_ = new QLabel(tr("Trouvés : 0"));
    bar->addWidget(foundLabel_, 1);
    progress_ = new QProgressBar;
    progress_->setRange(0, 1000);
    progress_->setMaximumWidth(200);
    progress_->setMaximumHeight(10);
    progress_->setTextVisible(false);
    progress_->hide(); // montrée pendant un scan
    bar->addWidget(progress_);

    auto* split = new QSplitter(Qt::Horizontal);
    resultsView_ = new QTableView;
    resultsView_->setModel(results_);
    resultsView_->setSelectionBehavior(QAbstractItemView::SelectRows);
    resultsView_->setContextMenuPolicy(Qt::CustomContextMenu);
    resultsView_->verticalHeader()->hide();
    resultsView_->verticalHeader()->setDefaultSectionSize(20);
    resultsView_->setWordWrap(false);
    resultsView_->setTextElideMode(Qt::ElideMiddle); // « libstdc++.so…+2734A0 » : module et décalage restent lisibles
    resultsView_->horizontalHeader()->setSectionResizeMode(ScanResultsModel::ColAddress, QHeaderView::Stretch);
    resultsView_->setColumnWidth(ScanResultsModel::ColValue, 110);
    resultsView_->setColumnWidth(ScanResultsModel::ColPrevious, 110);
    resultsView_->viewport()->installEventFilter(this);
    hint_ = new EmptyHint(resultsView_, [this] {
        if (!ws_.isOpen() || scanning_) return QString();
        if (scanner_ && scanner_->hasResults()) return tr("Aucune adresse ne correspond.\nAnnulez ce scan, ou recommencez avec « Nouveau scan ».");
        return tr("Saisissez une valeur affichée par le programme (vie, score…), puis « Premier scan ».\n"
                  "Quand elle a changé, saisissez la nouvelle et « Scan suivant ».");
    });
    resultsView_->setShowGrid(false);
    resultsView_->setAlternatingRowColors(true);
    split->addWidget(resultsView_);
    auto* scroll = new QScrollArea;
    QWidget* panel = buildScanPanel();
    scroll->setWidget(panel);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setMinimumWidth(panel->minimumSizeHint().width() + scroll->verticalScrollBar()->sizeHint().width());
    split->addWidget(scroll);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 2);
    lay->addWidget(split, 1);

    connect(resultsView_, &QTableView::doubleClicked, this, [this](const QModelIndex& idx) { addResultsToTable({idx.row()}); });
    connect(resultsView_, &QTableView::customContextMenuRequested, this, &ScannerTool::contextMenu);

    refreshTimer_.setInterval(500);
    connect(&refreshTimer_, &QTimer::timeout, this, [this] {
        if (!ws_.isOpen() || scanning_ || results_->rowCount() == 0 || !isVisible()) return;
        int first = resultsView_->rowAt(0);
        int last = resultsView_->rowAt(resultsView_->viewport()->height());
        if (first < 0) first = 0;
        if (last < 0) last = results_->rowCount() - 1;
        results_->refreshValues(first, last);
    });
    refreshTimer_.start();
    progressTimer_.setInterval(100);
    connect(&progressTimer_, &QTimer::timeout, this, [this] {
        if (scanner_) progress_->setValue(static_cast<int>(scanner_->progress() * 1000));
    });
    connect(&scanWatcher_, &QFutureWatcher<ScanOutcome>::finished, this, &ScannerTool::scanFinished);
    connect(&ws, &Workspace::aboutToCloseProcess, this, &ScannerTool::stopScan);
    connect(&ws, &Workspace::processChanged, this, &ScannerTool::processChanged);
    processChanged();

    // Lua : scan.first, scan.next, scan.count, scan.results, scan.reset.
    auto& hooks = LuaEngine::uiHooks();
    hooks.scan = [this](const LuaEngine::UiHooks::ScanRequest& r, QString* error) { return scriptScan(r, error); };
    hooks.scanCount = [this]() -> qint64 { return scanner_ && scanner_->hasResults() ? qint64(scanner_->count()) : -1; };
    hooks.scanResults = [this](int max) {
        QList<QPair<quint64, QString>> rows;
        if (!scanner_ || !scanner_->hasResults() || scanning_) return rows;
        const ValueType type = scanner_->valueType();
        for (const ScanHit& h : scanner_->results(0, size_t(max))) {
            // Valeur actuelle (celle du dernier scan si la mémoire n'est plus lisible).
            std::vector<uint8_t> now(h.value.size());
            const bool read = ws_.isOpen() && ws_.process().readExact(h.address, now.data(), now.size());
            const auto& v = read ? now : h.value;
            rows.append({h.address, QString::fromStdString(formatValue(type, v.data(), v.size(), hex_->isChecked(), scanSign()))});
        }
        return rows;
    };
    hooks.scanReset = [this] {
        if (scanning_ || !scanner_) return;
        scanner_->reset();
        results_->clear();
        updateScanTypes();
        updateScanUi();
    };
}

bool ScannerTool::eventFilter(QObject* watched, QEvent* event)
{
    // Trop étroit pour trois colonnes : la valeur précédente reste dans l'infobulle de la valeur.
    if (event->type() == QEvent::Resize && watched == resultsView_->viewport()) {
        const bool narrow = resultsView_->viewport()->width() < 420;
        if (resultsView_->isColumnHidden(ScanResultsModel::ColPrevious) != narrow)
            resultsView_->setColumnHidden(ScanResultsModel::ColPrevious, narrow);
    }
    return QWidget::eventFilter(watched, event);
}

ScannerTool::~ScannerTool()
{
    stopScan();
    auto& hooks = LuaEngine::uiHooks();
    hooks.scan = {};
    hooks.scanCount = {};
    hooks.scanResults = {};
    hooks.scanReset = {};
}

bool ScannerTool::scriptScan(const LuaEngine::UiHooks::ScanRequest& r, QString* error)
{
    auto fail = [error](const QString& why) {
        *error = why;
        return false;
    };
    if (!ws_.isOpen() || !scanner_) return fail(tr("aucun processus ouvert"));
    if (scanning_) return fail(tr("un scan est déjà en cours"));
    if (!r.first && !scanner_->hasResults()) return fail(tr("aucune recherche à affiner : commencez par scan.first"));
    if (r.first && scanner_->hasResults()) { // « Nouveau scan »
        scanner_->reset();
        results_->clear();
    }
    static const QHash<QString, ValueType> types{{"byte", ValueType::Byte},     {"int16", ValueType::Int16},       {"int32", ValueType::Int32},
                                                 {"int64", ValueType::Int64},   {"float", ValueType::Float},       {"double", ValueType::Double},
                                                 {"string", ValueType::String}, {"string16", ValueType::String16}, {"bytes", ValueType::ByteArray}};
    static const QHash<QString, ScanType> compares{
        {"exact", ScanType::Exact},         {"greater", ScanType::Greater},         {"less", ScanType::Less},
        {"between", ScanType::Between},     {"unknown", ScanType::Unknown},         {"increased", ScanType::Increased},
        {"increasedBy", ScanType::IncreasedBy}, {"decreased", ScanType::Decreased}, {"decreasedBy", ScanType::DecreasedBy},
        {"changed", ScanType::Changed},     {"unchanged", ScanType::Unchanged}};
    if (!r.type.isEmpty()) {
        if (!types.contains(r.type)) return fail(tr("type inconnu « %1 » (byte, int16, int32, int64, float, double, string, string16, bytes)").arg(r.type));
        if (!r.first && types.value(r.type) != scanner_->valueType()) return fail(tr("le type ne change pas entre deux scans"));
        valueType_->setCurrentIndex(valueType_->findData(static_cast<int>(types.value(r.type))));
    }
    updateScanTypes();
    const ScanType compare = r.compare.isEmpty() ? (r.value.isEmpty() && !r.first ? ScanType::Changed : ScanType::Exact) : compares.value(r.compare, ScanType(255));
    const int at = scanType_->findData(static_cast<int>(compare));
    if (at < 0)
        return fail(r.compare.isEmpty() || compares.contains(r.compare)
                        ? tr("comparaison « %1 » impossible pour ce scan").arg(r.compare.isEmpty() ? QStringLiteral("exact") : r.compare)
                        : tr("comparaison inconnue « %1 » (exact, greater, less, between, unknown, increased, increasedBy, decreased, "
                             "decreasedBy, changed, unchanged)").arg(r.compare));
    scanType_->setCurrentIndex(at);
    value1_->setText(r.value);
    value2_->setText(r.value2);
    if (r.hex >= 0) hex_->setChecked(r.hex);
    updateScanUi();
    ScanParams p = collectParams();
    if (scanTypeNeedsValue(p.scan) && r.value.trimmed().isEmpty()) return fail(tr("valeur à rechercher manquante"));
    // Comme startScan, mais dans ce fil : le script attend le résultat.
    cm::DebugSession* dbg = ws_.debugger();
    resumeAfterScan_ = false;
    if (p.pauseWhileScanning && dbg && dbg->attached()) {
        p.pauseWhileScanning = false;
        if (!dbg->stopped()) {
            ws_.expectSilentPause();
            dbg->pause();
            resumeAfterScan_ = true;
            for (int i = 0; i < 200 && !dbg->stopped(); ++i) QThread::msleep(10);
        }
    }
    ws_.log(r.first ? tr("Premier scan en cours…") : tr("Scan suivant en cours…"));
    std::string err;
    const bool ok = r.first ? scanner_->firstScan(p, &err) : scanner_->nextScan(p, &err);
    finishScan(ok, QString::fromStdString(err), true);
    if (!ok) *error = QString::fromStdString(err);
    return ok;
}

void ScannerTool::stopScan()
{
    if (scanner_) scanner_->cancel();
    scanWatcher_.waitForFinished();
}

void ScannerTool::processChanged()
{
    stopScan();
    scanner_.reset();
    results_->clear();
    module_->clear();
    if (ws_.isOpen()) {
        scanner_ = std::make_unique<Scanner>(ws_.process());
        module_->addItem(tr("(tous les modules et la mémoire)"));
        auto& proc = ws_.process();
        auto mods = proc.modules(true);
        for (auto& m : mods) // le module principal d'abord
            if (m.name == proc.name()) module_->addItem(QString::fromStdString(m.name));
        for (auto& m : mods)
            if (m.name != proc.name()) module_->addItem(QString::fromStdString(m.name));
    }
    updateScanTypes();
    updateScanUi();
}

QWidget* ScannerTool::buildScanPanel()
{
    auto* panel = new QWidget;
    auto* lay = new QVBoxLayout(panel);
    lay->setContentsMargins(8, 8, 8, 8);

    auto* btnRow = new QHBoxLayout;
    firstBtn_ = new QPushButton(tr("Premier scan"));
    firstBtn_->setObjectName("Primary");
    nextBtn_ = new QPushButton(tr("Scan suivant"));
    undoBtn_ = new QPushButton(theme::icon("undo"), QString());
    undoBtn_->setObjectName("ScanUndo");
    undoBtn_->setToolTip(tr("Annuler le scan"));
    undoBtn_->setAccessibleName(tr("Annuler le scan"));
    undoBtn_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    cancelBtn_ = new QPushButton(tr("Stop"));
    cancelBtn_->setVisible(false);
    btnRow->addWidget(firstBtn_);
    btnRow->addWidget(nextBtn_);
    btnRow->addWidget(undoBtn_);
    btnRow->addWidget(cancelBtn_);
    lay->addLayout(btnRow);

    auto* valBox = new QGroupBox(tr("Valeur"));
    auto* grid = new QGridLayout(valBox);
    value1_ = new QLineEdit;
    value1_->setPlaceholderText(tr("Valeur recherchée"));
    value2_ = new QLineEdit;
    andLabel_ = new QLabel(tr("et"));
    hex_ = new QCheckBox(tr("Hexa"));
    signed_ = new QCheckBox(tr("Signé"));
    signed_->setToolTip(tr("Entiers : valeurs négatives possibles (-128 à 127 pour un octet). Décoché : 0 à 255.\n"
                           "Compte pour l'affichage et pour les comparaisons (plus grand, plus petit, entre…)."));
    invert_ = new QCheckBox(tr("Pas"));
    invert_->setToolTip(tr("Inverse la recherche : garde tout ce qui NE correspond PAS (toute valeur sauf 100, "
                           "hors de l'intervalle, a changé ↔ n'a pas changé…)."));
    grid->addWidget(value1_, 0, 0, 1, 3);
    grid->addWidget(andLabel_, 1, 0);
    grid->addWidget(value2_, 1, 1, 1, 2);
    auto* checks = new QHBoxLayout;
    checks->addWidget(hex_);
    checks->addWidget(signed_);
    checks->addWidget(invert_);
    checks->addStretch();
    grid->addLayout(checks, 2, 0, 1, 3);
    grid->addWidget(new QLabel(tr("Type de scan :")), 3, 0);
    scanType_ = new QComboBox;
    grid->addWidget(scanType_, 3, 1, 1, 2);
    grid->addWidget(new QLabel(tr("Type de valeur :")), 4, 0);
    valueType_ = new QComboBox;
    for (auto t : allValueTypes()) valueType_->addItem(QString::fromUtf8(valueTypeLabel(t)), static_cast<int>(t));
    valueType_->setCurrentIndex(2);
    signed_->setChecked(isSignedType(ValueType::Int32, Sign::Default));
    grid->addWidget(valueType_, 4, 1, 1, 2);
    roundingLabel_ = new QLabel(tr("Flottants :"));
    grid->addWidget(roundingLabel_, 5, 0);
    rounding_ = new QComboBox;
    rounding_->addItem(tr("Arrondi (par défaut)"), static_cast<int>(FloatRounding::Rounded));
    rounding_->addItem(tr("Tronqué"), static_cast<int>(FloatRounding::Truncated));
    rounding_->addItem(tr("Exact"), static_cast<int>(FloatRounding::Exact));
    grid->addWidget(rounding_, 5, 1, 1, 2);
    caseSensitive_ = new QCheckBox(tr("Sensible à la casse"));
    grid->addWidget(caseSensitive_, 6, 0, 1, 3);
    lay->addWidget(valBox);

    auto* opt = new QGroupBox(tr("Options du scan mémoire"));
    auto* form = new QFormLayout(opt);
    module_ = new QComboBox;
    form->addRow(tr("Module :"), module_);
    auto* range = new QHBoxLayout;
    start_ = new QLineEdit("0000000000000000");
    end_ = new QLineEdit("00007FFFFFFFFFFF");
    start_->setFont(theme::monospaceFont());
    end_->setFont(theme::monospaceFont());
    for (QLineEdit* e : {start_, end_}) // 16 chiffres entiers
        e->setMinimumWidth(QFontMetrics(theme::monospaceFont()).horizontalAdvance(QString(16, QLatin1Char('0'))) + 26);
    range->addWidget(start_);
    range->addWidget(new QLabel("→"));
    range->addWidget(end_);
    form->addRow(tr("Plage :"), range);
    auto* flags = new QHBoxLayout;
    writable_ = new QCheckBox(tr("Inscriptible"));
    writable_->setTristate(true);
    writable_->setCheckState(Qt::Checked);
    writable_->setToolTip(tr("Coché : oui · décoché : non · grisé : indifférent"));
    executable_ = new QCheckBox(tr("Exécutable"));
    executable_->setTristate(true);
    executable_->setCheckState(Qt::PartiallyChecked);
    executable_->setToolTip(writable_->toolTip());
    flags->addWidget(writable_);
    flags->addWidget(executable_);
    flags->addStretch();
    form->addRow(tr("Mémoire :"), flags);
    auto* fast = new QHBoxLayout;
    fastScan_ = new QCheckBox(tr("Scan rapide, alignement"));
    fastScan_->setChecked(true);
    alignment_ = new QSpinBox;
    alignment_->setRange(0, 64);
    alignment_->setSpecialValueText(tr("auto"));
    fast->addWidget(fastScan_);
    fast->addWidget(alignment_);
    fast->addStretch();
    form->addRow(QString(), fast);
    pauseScan_ = new QCheckBox(tr("Mettre le jeu en pause pendant le scan"));
    form->addRow(QString(), pauseScan_);
    lay->addWidget(opt);
    lay->addStretch();

    connect(firstBtn_, &QPushButton::clicked, this, [this] {
        if (scanner_ && scanner_->hasResults()) {
            scanner_->reset();
            results_->clear();
            updateScanTypes();
            updateScanUi();
        } else {
            startScan(true);
        }
    });
    connect(nextBtn_, &QPushButton::clicked, this, [this] { startScan(false); });
    connect(value1_, &QLineEdit::returnPressed, this, [this] { startScan(!(scanner_ && scanner_->hasResults())); });
    connect(value2_, &QLineEdit::returnPressed, this, [this] { startScan(!(scanner_ && scanner_->hasResults())); });
    connect(undoBtn_, &QPushButton::clicked, this, &ScannerTool::undoScan);
    connect(cancelBtn_, &QPushButton::clicked, this, [this] {
        if (scanner_) scanner_->cancel();
    });
    connect(scanType_, &QComboBox::currentIndexChanged, this, &ScannerTool::updateScanUi);
    connect(valueType_, &QComboBox::currentIndexChanged, this, [this] {
        // Chaque type retrouve sa lecture habituelle (octet non signé, autres tailles signées).
        signed_->setChecked(isSignedType(static_cast<ValueType>(valueType_->currentData().toInt()), Sign::Default));
        updateScanTypes();
        updateScanUi();
    });
    connect(hex_, &QCheckBox::toggled, results_, &ScanResultsModel::setHex);
    connect(signed_, &QCheckBox::toggled, this, [this] { results_->setSign(scanSign()); });
    return panel;
}

void ScannerTool::updateScanTypes()
{
    const bool next = scanner_ && scanner_->hasResults();
    const auto vt = static_cast<ValueType>(valueType_->currentData().toInt());
    const int prev = scanType_->currentData().isValid() ? scanType_->currentData().toInt() : 0;
    QSignalBlocker b(scanType_);
    scanType_->clear();
    std::vector<ScanType> types;
    if (!isNumeric(vt)) {
        types = {ScanType::Exact};
        if (next) types.insert(types.end(), {ScanType::Changed, ScanType::Unchanged});
    } else if (!next) {
        types = {ScanType::Exact, ScanType::Greater, ScanType::Less, ScanType::Between, ScanType::Unknown};
    } else {
        types = {ScanType::Exact,     ScanType::Greater,     ScanType::Less,      ScanType::Between,
                 ScanType::Increased, ScanType::IncreasedBy, ScanType::Decreased, ScanType::DecreasedBy,
                 ScanType::Changed,   ScanType::Unchanged};
    }
    for (auto t : types) scanType_->addItem(QString::fromUtf8(scanTypeLabel(t)), static_cast<int>(t));
    int idx = scanType_->findData(prev);
    scanType_->setCurrentIndex(idx >= 0 ? idx : 0);
}

void ScannerTool::updateScanUi()
{
    const bool open = ws_.isOpen();
    const bool has = scanner_ && scanner_->hasResults();
    if (scanType_->count() == 0) updateScanTypes();
    const auto st = static_cast<ScanType>(scanType_->currentData().toInt());
    const auto vt = static_cast<ValueType>(valueType_->currentData().toInt());
    value1_->setEnabled(scanTypeNeedsValue(st) && !scanning_);
    const bool two = scanTypeNeedsTwoValues(st);
    value2_->setVisible(two);
    andLabel_->setVisible(two);
    hex_->setEnabled(isInteger(vt));
    signed_->setEnabled(isInteger(vt));
    rounding_->setVisible(isFloating(vt));
    roundingLabel_->setVisible(isFloating(vt));
    caseSensitive_->setVisible(vt == ValueType::String || vt == ValueType::String16);
    invert_->setEnabled(st != ScanType::Unknown && !scanning_);
    alignment_->setEnabled(isNumeric(vt));
    fastScan_->setEnabled(isNumeric(vt));
    firstBtn_->setText(has ? tr("Nouveau scan") : tr("Premier scan"));
    firstBtn_->setEnabled(open && !scanning_);
    nextBtn_->setEnabled(open && has && !scanning_);
    undoBtn_->setEnabled(open && has && scanner_->canUndo() && !scanning_);
    valueType_->setEnabled(!has && !scanning_);
    cancelBtn_->setVisible(scanning_);
    module_->setEnabled(!has && !scanning_);
    if (hint_) hint_->refresh();
    if (!has) foundLabel_->setText(open ? tr("Trouvés : 0") : tr("Ouvrez un processus pour rechercher des valeurs."));
}

Sign ScannerTool::scanSign() const
{
    const auto vt = static_cast<ValueType>(valueType_->currentData().toInt());
    return isInteger(vt) ? makeSign(vt, signed_->isChecked()) : Sign::Default;
}

ScanParams ScannerTool::collectParams() const
{
    ScanParams p;
    p.type = static_cast<ValueType>(valueType_->currentData().toInt());
    p.scan = static_cast<ScanType>(scanType_->currentData().toInt());
    p.value1 = value1_->text().toStdString();
    p.value2 = value2_->text().toStdString();
    p.hex = hex_->isChecked();
    p.sign = scanSign();
    p.rounding = static_cast<FloatRounding>(rounding_->currentData().toInt());
    p.caseSensitive = caseSensitive_->isChecked();
    p.invert = invert_->isChecked() && invert_->isEnabled();
    p.start = static_cast<uint64_t>(parseInt(start_->text().toStdString(), true).value_or(0));
    p.end = static_cast<uint64_t>(parseInt(end_->text().toStdString(), true).value_or(0x7FFFFFFFFFFF));
    auto tri = [](QCheckBox* c) { return c->checkState() == Qt::Checked ? 1 : c->checkState() == Qt::Unchecked ? 0 : -1; };
    p.writable = tri(writable_);
    p.executable = tri(executable_);
    p.fastScan = fastScan_->isChecked();
    p.alignment = static_cast<uint32_t>(alignment_->value());
    p.pauseWhileScanning = pauseScan_->isChecked();
    if (module_->currentIndex() > 0) p.module = module_->currentText().toStdString();
    return p;
}

void ScannerTool::startScan(bool first)
{
    if (!ws_.isOpen() || !scanner_ || scanning_) return;
    if (first && scanner_->hasResults()) return;
    ScanParams p = collectParams();
    if (scanTypeNeedsValue(p.scan) && value1_->text().trimmed().isEmpty()) {
        value1_->setFocus();
        ws_.log(tr("Entrez une valeur à rechercher."));
        return;
    }
    // Débogueur attaché : SIGSTOP serait intercepté par ptrace ; c'est lui qui arrête le jeu.
    cm::DebugSession* dbg = ws_.debugger();
    resumeAfterScan_ = false;
    if (p.pauseWhileScanning && dbg && dbg->attached()) {
        p.pauseWhileScanning = false;
        if (!dbg->stopped()) {
            ws_.expectSilentPause();
            dbg->pause();
            resumeAfterScan_ = true;
        }
    }
    scanning_ = true;
    progress_->setValue(0);
    progress_->show();
    progressTimer_.start();
    updateScanUi();
    ws_.log(first ? tr("Premier scan en cours…") : tr("Scan suivant en cours…"));
    Scanner* sc = scanner_.get();
    const bool waitStop = resumeAfterScan_;
    scanWatcher_.setFuture(QtConcurrent::run([sc, p, first, dbg, waitStop]() {
        ScanOutcome o;
        std::string err;
        // Attendre l'arrêt effectif (pause asynchrone), au plus deux secondes.
        for (int i = 0; waitStop && i < 200 && !dbg->stopped(); ++i) QThread::msleep(10);
        o.ok = first ? sc->firstScan(p, &err) : sc->nextScan(p, &err);
        o.error = QString::fromStdString(err);
        return o;
    }));
}

void ScannerTool::scanFinished()
{
    scanning_ = false;
    progressTimer_.stop();
    progress_->hide();
    if (!scanner_) { // processus fermé pendant le scan
        updateScanUi();
        return;
    }
    const auto o = scanWatcher_.result();
    finishScan(o.ok, o.error);
}

void ScannerTool::finishScan(bool ok, const QString& error, bool script)
{
    if (resumeAfterScan_) {
        resumeAfterScan_ = false;
        if (auto* dbg = ws_.debugger(); dbg && dbg->attached() && dbg->stopped()) dbg->resume();
    }
    if (!ok) {
        ws_.log(error);
        if (!script && !error.contains(tr("annulé"))) ws_.error(error); // un script reçoit l'erreur, sans dialogue
    } else {
        QString msg = tr("Scan terminé : %L1 résultat(s).").arg(scanner_->count());
        if (const quint64 disk = scanner_->snapshotBytesOnDisk()) msg += tr(" Instantané de %L1 Mio conservé sur disque.").arg(disk >> 20);
        ws_.log(msg);
    }
    updateScanTypes();
    showResults();
    updateScanUi();
}

void ScannerTool::undoScan()
{
    if (scanner_ && scanner_->undo()) {
        showResults();
        updateScanUi();
    }
}

void ScannerTool::showResults()
{
    if (!scanner_ || !scanner_->hasResults()) {
        results_->clear();
        foundLabel_->setText(tr("Trouvés : 0"));
        return;
    }
    const size_t n = scanner_->count();
    results_->setResults(scanner_->results(0, kMaxDisplayedResults), scanner_->valueType(), hex_->isChecked(), scanSign());
    foundLabel_->setText(n > kMaxDisplayedResults
                             ? tr("Trouvés : %L1 (affichage des %L2 premiers — affinez avec « Scan suivant »)").arg(n).arg(kMaxDisplayedResults)
                             : tr("Trouvés : %L1").arg(n));
}

QList<int> ScannerTool::selectedRows() const
{
    QList<int> rows;
    for (auto& i : resultsView_->selectionModel()->selectedRows()) rows << i.row();
    return rows;
}

void ScannerTool::addResultsToTable(const QList<int>& rows)
{
    for (int r : rows) {
        if (r < 0 || r >= results_->rowCount()) continue;
        ws_.addEntry(tr("Sans description"), QString::fromStdString(hexAddress(results_->address(r))), results_->type(),
                     static_cast<int>(results_->valueSize(r)), scanSign());
    }
}

void ScannerTool::contextMenu(const QPoint& pos)
{
    auto rows = selectedRows();
    if (rows.isEmpty()) return;
    const uint64_t a = results_->address(rows.first());
    const int size = static_cast<int>(std::min<size_t>(8, results_->valueSize(rows.first())));
    QMenu m(this);
    m.addAction(tr("Ajouter à la table (%1)").arg(rows.size()), this, [this, rows] { addResultsToTable(rows); });
    m.addSeparator();
    m.addAction(tr("Qu'est-ce qui écrit à cette adresse ?"), this, [this, a, size] { emit ws_.watchRequested(a, size, WatchKind::Write); });
    m.addAction(tr("Qu'est-ce qui accède à cette adresse ?"), this, [this, a, size] { emit ws_.watchRequested(a, size, WatchKind::Access); });
    m.addAction(theme::icon("breakpoint"), tr("Point d'arrêt à l'écriture"), this, [this, a, size] { ws_.addBreakpoint(a, WatchKind::Write, size, true); });
    m.addAction(theme::icon("hex"), tr("Parcourir cette zone mémoire"), this, [this, a] { emit ws_.dataRequested(a); });
    m.addAction(theme::icon("pointer"), tr("Scan de pointeurs pour cette adresse…"), this, [this, a] { emit ws_.pointerScanRequested(a); });
    m.addAction(tr("Copier l'adresse"), this, [a] { QApplication::clipboard()->setText(QString::fromStdString(hexAddress(a))); });
    m.exec(resultsView_->viewport()->mapToGlobal(pos));
}

// ====================================================================== Table de triche

CheatTableTool::CheatTableTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    CheatTableModel* table = ws.table();
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    QHBoxLayout* bar = nullptr;
    lay->addWidget(stripBar(bar));
    auto* addAddr = toolButton("add", tr("Ajouter une adresse…"));
    auto* addScript = toolButton("script", tr("Nouveau script…"));
    auto* addGroup = toolButton("group", tr("Nouveau groupe…"));
    addGroup->setToolTip(tr("Crée un groupe ; s'il y a une sélection dans la table, elle y est placée."));
    bar->addWidget(addAddr);
    bar->addWidget(addScript);
    bar->addWidget(addGroup);
    bar->addStretch();

    view_ = new QTableView;
    view_->setModel(table);
    view_->setSelectionBehavior(QAbstractItemView::SelectRows);
    view_->setContextMenuPolicy(Qt::CustomContextMenu);
    view_->setEditTriggers(QAbstractItemView::EditKeyPressed | QAbstractItemView::SelectedClicked);
    view_->verticalHeader()->hide();
    view_->verticalHeader()->setDefaultSectionSize(22);
    // La description prend la place que laissent les autres colonnes : la valeur reste toujours visible.
    view_->horizontalHeader()->setSectionResizeMode(CheatTableModel::ColDescription, QHeaderView::Stretch);
    view_->setColumnWidth(CheatTableModel::ColActive, 50);
    view_->setColumnWidth(CheatTableModel::ColAddress, 190);
    view_->setColumnWidth(CheatTableModel::ColType, 100);
    view_->setColumnWidth(CheatTableModel::ColValue, 150);
    view_->setAlternatingRowColors(true);
    view_->setWordWrap(false);
    new EmptyHint(view_, [] {
        return tr("Table vide.\nDouble-cliquez sur un résultat de la recherche, ou utilisez « Ajouter une adresse… ».\n"
                  "Menu Triche › Tables › Ouvrir une table… pour reprendre une table enregistrée.");
    });
    lay->addWidget(view_, 1);

    connect(table, &CheatTableModel::structureChanged, this, &CheatTableTool::applyCollapsedRows);
    connect(&ws, &Workspace::entryAdded, this, [this](int row) {
        view_->scrollTo(ws_.table()->index(row, 0));
    });
    connect(view_, &QTableView::customContextMenuRequested, this, &CheatTableTool::contextMenu);
    connect(view_, &QTableView::doubleClicked, this, [this](const QModelIndex& idx) {
        auto* table = ws_.table();
        auto& e = table->entry(idx.row());
        if (e.kind == CheatEntry::Group) {
            // Double-clic : replier / déplier (F2 ou le menu contextuel pour renommer).
            if (idx.column() != CheatTableModel::ColActive) table->setCollapsed(idx.row(), !e.collapsed);
            return;
        }
        if (e.kind == CheatEntry::Script) {
            if (idx.column() != CheatTableModel::ColActive) editScript(idx.row());
            return;
        }
        if (idx.column() == CheatTableModel::ColValue) changeValue({idx.row()});
        else if (idx.column() == CheatTableModel::ColDescription || idx.column() == CheatTableModel::ColAddress) view_->edit(idx);
    });
    connect(addAddr, &QToolButton::clicked, this, [this] { addAddressDialog(ws_, this); });
    connect(addScript, &QToolButton::clicked, this, [this] { newScriptDialog(ws_, this); });
    connect(addGroup, &QToolButton::clicked, this, [this] {
        newGroup(view_->selectionModel()->hasSelection() ? selectedRows() : QList<int>());
    });
    // Suppr pour supprimer, Espace pour (dés)activer.
    auto* del = new QAction(view_);
    del->setShortcut(QKeySequence::Delete);
    del->setShortcutContext(Qt::WidgetShortcut);
    connect(del, &QAction::triggered, this, [this] { removeRows(selectedRows()); });
    view_->addAction(del);
    auto* toggle = new QAction(view_);
    toggle->setShortcut(Qt::Key_Space);
    toggle->setShortcutContext(Qt::WidgetShortcut);
    connect(toggle, &QAction::triggered, this, [this] {
        auto* table = ws_.table();
        // Un groupe sélectionné avec son contenu ne bascule qu'une fois.
        for (int r : table->topRows(selectedRows())) {
            QString err;
            if (!table->setActive(r, table->checkState(r) != Qt::Checked, &err)) ws_.error(err);
        }
    });
    view_->addAction(toggle);
}

QList<int> CheatTableTool::selectedRows() const
{
    QList<int> rows;
    for (auto& i : view_->selectionModel()->selectedRows()) rows << i.row();
    if (rows.isEmpty() && view_->currentIndex().isValid()) rows << view_->currentIndex().row();
    return rows;
}

void CheatTableTool::applyCollapsedRows()
{
    auto* table = ws_.table();
    const auto hidden = table->hiddenRows();
    for (int r = 0; r < table->rowCount(); ++r) view_->setRowHidden(r, hidden[static_cast<size_t>(r)]);
}

void CheatTableTool::addAddressDialog(Workspace& ws, QWidget* parent)
{
    auto& proc = ws.process();
    QDialog dlg(parent);
    dlg.setWindowTitle(tr("Ajouter une adresse"));
    auto* form = new QFormLayout(&dlg);
    auto* desc = new QLineEdit(tr("Sans description"));
    auto* addr = new QLineEdit;
    addr->setPlaceholderText(tr("ex : 7FF6A1B2C3D4, game.exe+1F00, [[game.exe+10]+28]+8"));
    auto* type = new QComboBox;
    for (auto t : allValueTypes()) type->addItem(QString::fromUtf8(valueTypeLabel(t)), static_cast<int>(t));
    type->setCurrentIndex(2);
    auto* sgn = new QCheckBox(tr("Signé"));
    sgn->setChecked(true);
    auto* len = new QSpinBox;
    len->setRange(1, 4096);
    len->setValue(16);
    auto* preview = new QLabel;
    preview->setFont(theme::monospaceFont());
    form->addRow(tr("Description :"), desc);
    form->addRow(tr("Adresse :"), addr);
    form->addRow(tr("Type :"), type);
    form->addRow(QString(), sgn);
    form->addRow(tr("Longueur (textes / AOB) :"), len);
    form->addRow(tr("Valeur actuelle :"), preview);
    auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    form->addRow(box);
    auto update = [&] {
        auto t = static_cast<ValueType>(type->currentData().toInt());
        len->setEnabled(!fixedSize(t));
        sgn->setEnabled(isInteger(t));
        std::string err;
        auto a = evaluateAddress(&proc, addr->text().toStdString(), &err);
        if (!a) {
            preview->setText(addr->text().isEmpty() ? QString() : QString::fromStdString(err));
            return;
        }
        size_t n = fixedSize(t) ? fixedSize(t) : static_cast<size_t>(len->value());
        std::vector<uint8_t> b(n);
        preview->setText(QString::fromStdString(hexAddress(*a)) + " = " +
                         (proc.readExact(*a, b.data(), n) ? QString::fromStdString(formatValue(t, b.data(), n, false, makeSign(t, sgn->isChecked()))) : "??"));
    };
    connect(addr, &QLineEdit::textChanged, &dlg, update);
    connect(type, &QComboBox::currentIndexChanged, &dlg, [&] {
        sgn->setChecked(isSignedType(static_cast<ValueType>(type->currentData().toInt()), Sign::Default));
        update();
    });
    connect(sgn, &QCheckBox::toggled, &dlg, update);
    connect(box, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(box, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    if (dlg.exec() != QDialog::Accepted || addr->text().trimmed().isEmpty()) return;
    auto t = static_cast<ValueType>(type->currentData().toInt());
    ws.addEntry(desc->text(), addr->text().trimmed(), t, fixedSize(t) ? 0 : len->value(),
                isInteger(t) ? makeSign(t, sgn->isChecked()) : Sign::Default);
}

void CheatTableTool::newScriptDialog(Workspace& ws, QWidget* parent)
{
    ScriptEditor ed(ws.process(), tr("Nouveau script"), QString(), parent);
    if (ed.exec() == QDialog::Accepted) ws.addScript(ed.description(), ed.script());
}

void CheatTableTool::editScript(int row)
{
    auto* table = ws_.table();
    auto& e = table->entry(row);
    if (e.active) {
        QMessageBox::information(this, tr("Script"), tr("Désactivez le script avant de le modifier."));
        return;
    }
    ScriptEditor ed(ws_.process(), e.description, e.script, this);
    if (ed.exec() != QDialog::Accepted) return;
    e.description = ed.description();
    e.script = ed.script();
    table->entryChanged(row);
    emit table->modified();
}

void CheatTableTool::changeValue(const QList<int>& rows)
{
    if (rows.isEmpty()) return;
    auto* table = ws_.table();
    auto& first = table->entry(rows.first());
    bool ok = false;
    QString v = QInputDialog::getText(this, tr("Modifier la valeur"),
                                      tr("Nouvelle valeur pour « %1 »%2 :")
                                          .arg(first.description, rows.size() > 1 ? tr(" (et %1 autres)").arg(rows.size() - 1) : ""),
                                      QLineEdit::Normal, first.display, &ok);
    if (!ok) return;
    for (int r : rows) {
        if (table->entry(r).kind != CheatEntry::Value) continue;
        QString err;
        if (!table->setValue(r, v, &err)) {
            ws_.error(err);
            return;
        }
    }
}

void CheatTableTool::removeRows(const QList<int>& rows)
{
    auto* table = ws_.table();
    // Supprimer un groupe emporte son contenu : on le dit avant.
    int extra = 0;
    QString name;
    for (int r : table->topRows(rows))
        if (table->hasChildren(r)) {
            if (name.isEmpty()) name = table->entry(r).description;
            for (int i = r + 1; i < table->blockEnd(r); ++i)
                if (!rows.contains(i)) ++extra;
        }
    if (extra > 0 &&
        QMessageBox::question(this, tr("Supprimer"),
                              tr("« %1 » contient %2 autre(s) ligne(s) qui seront supprimées aussi. Continuer ?\n\n"
                                 "Pour garder le contenu, utilisez « Dissocier le groupe ».")
                                  .arg(name)
                                  .arg(extra)) != QMessageBox::Yes)
        return;
    table->removeEntries(rows);
}

void CheatTableTool::newGroup(const QList<int>& rows)
{
    bool ok = false;
    const QString name = QInputDialog::getText(this, tr("Nouveau groupe"), tr("Nom du groupe :"), QLineEdit::Normal, tr("Nouveau groupe"), &ok);
    if (!ok || name.trimmed().isEmpty()) return;
    const int row = ws_.table()->groupRows(rows, name.trimmed());
    view_->selectRow(row);
    view_->scrollTo(ws_.table()->index(row, 0));
}

void CheatTableTool::contextMenu(const QPoint& pos)
{
    auto* table = ws_.table();
    auto rows = selectedRows();
    QMenu m(this);
    if (rows.isEmpty()) {
        m.addAction(theme::icon("add"), tr("Ajouter une adresse…"), this, [this] { addAddressDialog(ws_, this); });
        m.addAction(theme::icon("script"), tr("Nouveau script…"), this, [this] { newScriptDialog(ws_, this); });
        m.addAction(theme::icon("group"), tr("Nouveau groupe…"), this, [this] { newGroup({}); });
        m.exec(view_->viewport()->mapToGlobal(pos));
        return;
    }
    const int row = rows.first();
    auto& e = table->entry(row);
    if (e.kind == CheatEntry::Group) {
        m.addAction(tr("Renommer"), this, [this, row] { view_->edit(ws_.table()->index(row, CheatTableModel::ColDescription)); });
        m.addAction(e.collapsed ? tr("Déplier") : tr("Replier"), this,
                    [this, row] { ws_.table()->setCollapsed(row, !ws_.table()->entry(row).collapsed); });
        m.addAction(tr("Dissocier le groupe"), this, [this, row] { ws_.table()->ungroup(row); });
    } else if (e.kind == CheatEntry::Script) {
        m.addAction(theme::icon("script"), tr("Modifier le script…"), this, [this, row] { editScript(row); });
        // Code modifié par le script : octets réellement écrits s'il est actif, sinon résolus sans rien écrire.
        const auto* st = e.state.get();
        if (st && st->enabled && st->backup.size() > 1) {
            auto* sub = m.addMenu(theme::icon("cpu"), tr("Afficher dans le désassembleur"));
            for (auto& b : st->backup) {
                const uint64_t a = b.first;
                sub->addAction(QString::fromStdString(ws_.process().describeAddress(a)).replace('&', "&&"), this,
                               [this, a] { emit ws_.codeRequested(a); });
            }
        } else {
            m.addAction(theme::icon("cpu"), tr("Afficher dans le désassembleur"), this, [this, row] {
                const auto& en = ws_.table()->entry(row);
                if (en.state && en.state->enabled && !en.state->backup.empty()) {
                    emit ws_.codeRequested(en.state->backup.front().first);
                    return;
                }
                std::string err;
                auto ranges = PatchScript::patchedRanges(ws_.process(), en.script.toStdString(), &err);
                if (ranges.empty()) {
                    QMessageBox::information(this, tr("Afficher dans le désassembleur"),
                                             err.empty() ? tr("Ce script ne modifie aucun code existant.") : QString::fromStdString(err));
                    return;
                }
                emit ws_.codeRequested(ranges.front().first);
            });
        }
        m.actions().last()->setEnabled(ws_.isOpen());
    } else {
        m.addAction(tr("Modifier la valeur…"), this, [this, rows] { changeValue(rows); });
        m.addAction(tr("Modifier l'adresse"), this, [this, row] { view_->edit(ws_.table()->index(row, CheatTableModel::ColAddress)); });
        auto* typeMenu = m.addMenu(tr("Type"));
        for (auto t : allValueTypes()) {
            auto* a = typeMenu->addAction(QString::fromUtf8(valueTypeLabel(t)), this, [this, rows, t] {
                auto* table = ws_.table();
                for (int r : rows) {
                    auto& en = table->entry(r);
                    if (en.kind != CheatEntry::Value) continue;
                    // Un signe choisi explicitement est conservé, sinon le nouveau type garde sa lecture habituelle.
                    en.type = t;
                    if (!fixedSize(t) && en.length <= 0) en.length = 16;
                    en.frozen.clear();
                    en.active = false;
                    table->entryChanged(r);
                }
                emit table->modified();
            });
            a->setCheckable(true);
            a->setChecked(e.type == t);
        }
        auto* hexA = m.addAction(tr("Afficher en hexadécimal"), this, [this, rows](bool on) {
            for (int r : rows) ws_.table()->entry(r).hex = on;
            emit ws_.table()->modified();
        });
        hexA->setCheckable(true);
        hexA->setChecked(e.hex);
        if (isInteger(e.type)) {
            auto* signA = m.addAction(tr("Signé"), this, [this, rows](bool on) {
                auto* table = ws_.table();
                for (int r : rows) {
                    auto& en = table->entry(r);
                    if (en.kind != CheatEntry::Value || !isInteger(en.type)) continue;
                    en.sign = makeSign(en.type, on);
                    table->entryChanged(r);
                }
                emit table->modified();
            });
            signA->setCheckable(true);
            signA->setChecked(isSignedType(e.type, e.sign));
        }
        auto* fm = m.addMenu(tr("Mode de gel"));
        for (auto mode : {FreezeMode::Normal, FreezeMode::AllowIncrease, FreezeMode::AllowDecrease}) {
            auto* a = fm->addAction(freezeModeLabel(mode), this, [this, rows, mode] {
                for (int r : rows) ws_.table()->entry(r).freeze = mode;
                emit ws_.table()->modified();
            });
            a->setCheckable(true);
            a->setChecked(e.freeze == mode);
        }
        m.addSeparator();
        if (e.resolved) {
            const uint64_t a = *e.resolved;
            const int size = static_cast<int>(std::min<size_t>(8, e.byteSize()));
            m.addAction(tr("Qu'est-ce qui écrit à cette adresse ?"), this, [this, a, size] { emit ws_.watchRequested(a, size, WatchKind::Write); });
            m.addAction(tr("Qu'est-ce qui accède à cette adresse ?"), this, [this, a, size] { emit ws_.watchRequested(a, size, WatchKind::Access); });
            m.addAction(theme::icon("breakpoint"), tr("Point d'arrêt à l'écriture"), this, [this, a, size] { ws_.addBreakpoint(a, WatchKind::Write, size, true); });
            m.addAction(theme::icon("hex"), tr("Parcourir cette zone mémoire"), this, [this, a] { emit ws_.dataRequested(a); });
            if (isNumeric(e.type))
                m.addAction(theme::icon("history"), tr("Historique de la valeur"), this, [this, rows] {
                    for (int r : rows) {
                        const auto& en = ws_.table()->entry(r);
                        if (en.kind == CheatEntry::Value && isNumeric(en.type))
                            emit ws_.historyRequested(en.description, en.address, int(en.type), int(en.sign));
                    }
                });
            m.addAction(theme::icon("struct"), tr("Disséquer comme une structure"), this,
                        [this, a] { emit ws_.dissectRequested(QString::fromStdString(hexAddress(a))); });
            m.addAction(theme::icon("pointer"), tr("Scan de pointeurs pour cette adresse…"), this, [this, a] { emit ws_.pointerScanRequested(a); });
            m.addAction(tr("Copier l'adresse"), this, [a] { QApplication::clipboard()->setText(QString::fromStdString(hexAddress(a))); });
        }
    }
    m.addSeparator();
    m.addAction(tr("Grouper la sélection…"), this, [this, rows] { newGroup(rows); });
    {
        // Destinations : la racine et chaque groupe qui ne fait pas partie de la sélection.
        auto* mv = m.addMenu(tr("Déplacer vers"));
        mv->addAction(tr("(hors de tout groupe)"), this, [this, rows] { ws_.table()->moveToGroup(rows, -1); });
        const QList<int> tops = table->topRows(rows);
        for (int g = 0; g < table->rowCount(); ++g) {
            const auto& ge = table->entry(g);
            if (ge.kind != CheatEntry::Group) continue;
            bool inside = false;
            for (int t : tops) inside = inside || (g >= t && g < table->blockEnd(t));
            if (inside) continue;
            mv->addAction(QString(ge.depth * 2, QLatin1Char(' ')) + QString(ge.description).replace('&', "&&"), this,
                          [this, rows, g] { ws_.table()->moveToGroup(rows, g); });
        }
    }
    m.addAction(tr("Monter"), this, [this, row] { ws_.table()->moveEntry(row, -1); });
    m.addAction(tr("Descendre"), this, [this, row] { ws_.table()->moveEntry(row, 1); });
    m.addAction(tr("Supprimer"), this, [this, rows] { removeRows(rows); });
    m.exec(view_->viewport()->mapToGlobal(pos));
}

// ====================================================================== Speedhack

QWidget* createSpeedhackTool(Workspace& ws)
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);
    lay->setContentsMargins(10, 10, 10, 10);
    auto* row = new QHBoxLayout;
    auto* on = new QCheckBox(QObject::tr("Activer"));
    on->setToolTip(QObject::tr("Accélère ou ralentit le programme en modifiant le temps qu'il lit (clock_gettime, "
                               "gettimeofday). Programmes Linux 64 bits natifs ; la bibliothèque libcmspeed.so est "
                               "chargée dans le programme au premier usage."));
    auto* speed = new QDoubleSpinBox;
    speed->setRange(0.05, 50.0);
    speed->setDecimals(2);
    speed->setSingleStep(0.25);
    speed->setValue(2.0);
    speed->setSuffix(QStringLiteral(" ×"));
    row->addWidget(on);
    row->addWidget(speed, 1);
    lay->addLayout(row);
    auto* presets = new QHBoxLayout;
    for (double v : {0.25, 0.5, 1.0, 2.0, 5.0}) {
        auto* b = new QPushButton(QStringLiteral("×%1").arg(QLocale().toString(v)));
        QObject::connect(b, &QPushButton::clicked, w, [on, speed, v] {
            speed->setValue(v);
            on->setChecked(true);
        });
        presets->addWidget(b);
    }
    lay->addLayout(presets);
    auto* note = new QLabel(QObject::tr("Le débogueur intégré doit être détaché le temps de charger la bibliothèque "
                                        "(un seul outil peut tracer le programme)."));
    note->setWordWrap(true);
    note->setObjectName("Faint");
    lay->addWidget(note);
    lay->addStretch();

    auto apply = [&ws, on, speed] {
        if (!ws.isOpen()) {
            if (on->isChecked()) {
                QSignalBlocker b(on);
                on->setChecked(false);
                ws.error(QObject::tr("Ouvrez d'abord un processus."));
            }
            return;
        }
        const double v = on->isChecked() ? speed->value() : 1.0;
        if (v == 1.0 && !speedhackLoaded(ws.process())) return; // rien à défaire
        if (ws.attached() && !speedhackLoaded(ws.process())) {
            QSignalBlocker b(on);
            on->setChecked(false);
            ws.error(QObject::tr("Détachez le débogueur intégré le temps de charger le speedhack (un seul outil peut tracer le programme)."));
            return;
        }
        QApplication::setOverrideCursor(Qt::WaitCursor);
        std::string err;
        const bool ok = speedhackSet(ws.process(), v, &err);
        QApplication::restoreOverrideCursor();
        if (!ok) {
            QSignalBlocker b(on);
            on->setChecked(false);
            ws.error(QString::fromStdString(err));
            return;
        }
        ws.log(v == 1.0 ? QObject::tr("Speedhack : vitesse normale.") : QObject::tr("Speedhack : vitesse ×%1.").arg(QLocale().toString(v)));
    };
    QObject::connect(on, &QCheckBox::toggled, w, apply);
    QObject::connect(speed, &QDoubleSpinBox::valueChanged, w, [on, apply] {
        if (on->isChecked()) apply();
    });
    QObject::connect(&ws, &Workspace::processChanged, on, [on, &ws] {
        if (!ws.isOpen() && on->isChecked()) {
            QSignalBlocker b(on);
            on->setChecked(false);
        }
    });
    return w;
}
