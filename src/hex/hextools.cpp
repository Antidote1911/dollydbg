#include "hextools.h"

#include "expression.hpp"
#include "hexcore.hpp"
#include "hexeditor.h"
#include "hexreport.hpp"
#include "icons.h"
#include "patcherdialog.h"
#include "process.hpp"
#include "style.h"
#include "symbols.hpp"
#include "valuepreview.h"
#include "workspace.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QColorDialog>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFutureWatcher>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QHelpEvent>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListView>
#include <QSortFilterProxyModel>
#include <QSpinBox>
#include <QStringListModel>
#include <QMenu>
#include <QMessageBox>
#include <QMimeData>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QProgressDialog>
#include <QPushButton>
#include <QScrollArea>
#include <QSettings>
#include <QSplitter>
#include <QTabWidget>
#include <QTableWidget>
#include <QTimer>
#include <QToolButton>
#include <QToolTip>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QtConcurrent>

#include <algorithm>
#include <array>
#include <atomic>
#include <functional>
#include <climits>
#include <cmath>
#include <cstring>
#include <type_traits>
#include <memory>

using namespace hex;

namespace {

QString hexNum(uint64_t v) { return QStringLiteral("0x%1").arg(v, 0, 16).toUpper().replace(QLatin1String("0X"), QLatin1String("0x")); }

QWidget* stripWidget(QHBoxLayout*& l)
{
    auto* w = new QWidget;
    w->setObjectName("ToolBarStrip");
    w->setAttribute(Qt::WA_StyledBackground);
    l = new QHBoxLayout(w);
    l->setContentsMargins(6, 4, 6, 4);
    l->setSpacing(4);
    return w;
}

QToolButton* toolButton(const QString& iconName, const QString& tip)
{
    auto* b = theme::iconButton(iconName, tip);
    b->setAutoRaise(true);
    return b;
}

// Adresse ou décalage lisible pour un document (module+décalage en mémoire).
QString where(HexDocument* doc, uint64_t at)
{
    if (auto* ps = dynamic_cast<ProcessSource*>(&doc->source())) return QString::fromStdString(ps->process().describeAddress(at));
    return QStringLiteral("%1 (%2)").arg(hexNum(at)).arg(at);
}

// Préférences d'affichage partagées par les éditeurs.
void applyViewSettings(HexEditor* e)
{
    QSettings s;
    e->setBytesPerRow(s.value("hex/bytesPerRow", 16).toInt());
    e->setGroupSize(s.value("hex/group", 1).toInt());
    e->setByteColors(s.value("hex/byteColors", true).toBool());
}

// ====================================================================== volet d'éditeur

// Barre « Aller à », options d'affichage, éditeur et ligne d'état.
class EditorPane : public QWidget {
public:
    EditorPane(Workspace& ws, HexDocument* doc, bool withGoto = true, QWidget* parent = nullptr) : QWidget(parent), ws_(ws), doc_(doc)
    {
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);
        editor_ = new HexEditor(doc);
        editor_->setAccessibleName(doc->isMemory() ? tr("Éditeur de mémoire") : tr("Éditeur de fichier hexadécimal"));
        applyViewSettings(editor_);
        if (doc->isMemory()) editor_->setFitWidth(true); // pas les fichiers : la comparaison aligne deux vues
        if (withGoto) {
            QHBoxLayout* bar = nullptr;
            lay->addWidget(stripWidget(bar));
            goto_ = new QLineEdit;
            goto_->setAccessibleName(doc->isMemory() ? tr("Adresse") : tr("Décalage"));
            goto_->setClearButtonEnabled(true);
            goto_->setPlaceholderText(doc->isMemory() ? tr("Aller à : adresse, +décalage, module+décalage, [rsp+8]… (Ctrl+G)")
                                                      : tr("Aller à : décalage hexa, #décimal, +/-relatif, fin (Ctrl+G)"));
            bar->addWidget(goto_, 1);
            if (!doc->isMemory()) {
                auto* explore = new QPushButton(tr("Explorer ELF"));
                explore->setObjectName("openElfExplorer");
                explore->setCheckable(true);
                bar->addWidget(explore);
                connect(HexHub::of(ws), &HexHub::exploreElfRequested, explore, [doc, explore](HexDocument* requested) {
                    if (requested == doc) explore->setChecked(true);
                });
                connect(explore, &QPushButton::toggled, this, [this, lay](bool visible) {
                    if (!explorer_ && visible) {
                        explorer_ = createElfExplorer(editor_, HexHub::of(ws_));
                        lay->insertWidget(1, explorer_, 1);
                    }
                    if (explorer_) explorer_->setVisible(visible);
                });
                auto* symbols = new QPushButton(tr("Symboles ELF…"));
                bar->addWidget(symbols);
                connect(symbols, &QPushButton::clicked, this, &EditorPane::chooseFileSymbol);
            }
            auto* opts = toolButton("layout", tr("Affichage"));
            opts->setPopupMode(QToolButton::InstantPopup);
            opts->setMenu(optionsMenu());
            bar->addWidget(opts);
            connect(goto_, &QLineEdit::returnPressed, this, &EditorPane::gotoTyped);
            connect(editor_, &HexEditor::gotoRequested, this, [this] {
                goto_->setFocus();
                goto_->selectAll();
            });
        }
        lay->addWidget(editor_, 1);
        status_ = new QLabel;
        status_->setObjectName("HexStatus");
        status_->setContentsMargins(8, 2, 8, 2);
        status_->setTextInteractionFlags(Qt::TextSelectableByMouse);
        lay->addWidget(status_);
        messageTimer_ = new QTimer(this);
        messageTimer_->setSingleShot(true);
        connect(messageTimer_, &QTimer::timeout, this, &EditorPane::updateStatus);
        connect(editor_, &HexEditor::cursorChanged, this, &EditorPane::updateStatus);
        connect(editor_, &HexEditor::selectionChanged, this, &EditorPane::updateStatus);
        connect(doc_, &HexDocument::changed, this, &EditorPane::updateStatus);
        connect(editor_, &HexEditor::status, this, [this](const QString& m) {
            status_->setText(m);
            messageTimer_->start(4000);
        });
        HexHub::of(ws)->registerEditor(editor_);
        updateStatus();
    }
    HexEditor* editor() const { return editor_; }
    HexDocument* document() const { return doc_; }

private:
    QMenu* optionsMenu()
    {
        auto* m = new QMenu(this);
        auto* rows = m->addMenu(tr("Octets par ligne"));
        for (int n : {8, 16, 24, 32, 48, 64}) {
            auto* a = rows->addAction(QString::number(n), this, [this, n] {
                editor_->setBytesPerRow(n);
                QSettings().setValue("hex/bytesPerRow", n);
            });
            a->setCheckable(true);
            connect(rows, &QMenu::aboutToShow, a, [this, a, n] { a->setChecked(editor_->wantedBytesPerRow() == n); });
        }
        auto* groups = m->addMenu(tr("Groupement des octets"));
        for (int n : {1, 2, 4, 8}) {
            auto* a = groups->addAction(n == 1 ? tr("Octet par octet") : tr("Par %1 octets").arg(n), this, [this, n] {
                editor_->setGroupSize(n);
                QSettings().setValue("hex/group", n);
            });
            a->setCheckable(true);
            connect(groups, &QMenu::aboutToShow, a, [this, a, n] { a->setChecked(editor_->groupSize() == n); });
        }
        auto* colors = m->addAction(tr("Couleurs selon la valeur des octets"), this, [this](bool on) {
            editor_->setByteColors(on);
            QSettings().setValue("hex/byteColors", on);
        });
        colors->setCheckable(true);
        connect(m, &QMenu::aboutToShow, colors, [this, colors] { colors->setChecked(editor_->byteColors()); });
        if (!doc_->isMemory()) {
            m->addSeparator();
            auto* ins = m->addAction(tr("Mode insertion (Inser)"), this, [this](bool on) { editor_->setInsertMode(on); });
            ins->setCheckable(true);
            auto* ro = m->addAction(tr("Lecture seule"), this, [this](bool on) { editor_->setReadOnly(on); });
            ro->setCheckable(true);
            connect(m, &QMenu::aboutToShow, ins, [this, ins, ro] {
                ins->setChecked(editor_->insertMode());
                ro->setChecked(editor_->readOnly());
            });
        }
        return m;
    }

    void chooseFileSymbol()
    {
        const auto& src = doc_->source();
        const auto symbols = cm::elfFileSymbols(src.size(), [&](uint64_t off, void* dst, size_t n) {
            return src.readExact(off, dst, n);
        });
        if (symbols.empty()) {
            QMessageBox::information(this, tr("Symboles ELF"), tr("Aucun symbole ELF de taille connue associé aux octets de ce fichier."));
            return;
        }

        QDialog dialog(this);
        dialog.setWindowTitle(tr("Symboles ELF"));
        auto* layout = new QVBoxLayout(&dialog);
        auto* filter = new QLineEdit;
        filter->setPlaceholderText(tr("Filtrer…"));
        filter->setAccessibleName(tr("Filtrer…"));
        layout->addWidget(filter);
        QStringList labels;
        for (const auto& sym : symbols)
            labels << tr("%1 — %2 (%3 octets)").arg(QString::fromStdString(sym.name), hexNum(sym.offset)).arg(sym.size);
        QStringListModel model(labels);
        QSortFilterProxyModel proxy;
        proxy.setSourceModel(&model);
        proxy.setFilterCaseSensitivity(Qt::CaseInsensitive);
        auto* list = new QListView;
        list->setAccessibleName(tr("Symboles ELF"));
        list->setEditTriggers(QAbstractItemView::NoEditTriggers);
        list->setModel(&proxy);
        layout->addWidget(list);
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        layout->addWidget(buttons);
        auto updateSelection = [&] {
            auto first = proxy.index(0, 0);
            list->setCurrentIndex(first);
            buttons->button(QDialogButtonBox::Ok)->setEnabled(first.isValid());
        };
        connect(filter, &QLineEdit::textChanged, &dialog, [&](const QString& text) {
            proxy.setFilterFixedString(text);
            updateSelection();
        });
        connect(list, &QListView::activated, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        updateSelection();
        dialog.resize(600, 400);
        if (dialog.exec() != QDialog::Accepted) return;
        const QModelIndex chosen = proxy.mapToSource(list->currentIndex());
        if (!chosen.isValid()) return;
        const auto& sym = symbols[chosen.row()];
        editor_->selectRange(sym.offset, sym.offset + sym.size);
        editor_->setFocus();
    }

    void gotoTyped()
    {
        const QString t = goto_->text().trimmed();
        if (t.isEmpty()) return;
        if (doc_->isMemory()) {
            std::string err;
            auto a = cm::evaluateAddressNear(ws_.process(), t.toStdString(), editor_->cursor(), &err);
            if (!a) return QMessageBox::warning(this, tr("Aller à"), QString::fromStdString(err)), void();
            editor_->gotoOffset(*a);
        } else {
            // Décalage : hexa par défaut, #décimal, +/- relatif au curseur, « fin ».
            QString s = t.toLower();
            const uint64_t size = doc_->source().size();
            std::optional<uint64_t> target;
            if (s == "fin" || s == "end") target = size;
            else {
                int sign = 0;
                if (s.startsWith('+') || s.startsWith('-')) {
                    sign = s.startsWith('-') ? -1 : 1;
                    s = s.mid(1).trimmed();
                }
                bool ok = false;
                uint64_t v = 0;
                if (s.startsWith('#')) v = s.mid(1).toULongLong(&ok, 10);
                else {
                    if (s.startsWith("0x")) s = s.mid(2);
                    if (s.endsWith('h')) s.chop(1);
                    v = s.toULongLong(&ok, 16);
                }
                if (!ok) return QMessageBox::warning(this, tr("Aller à"), tr("Décalage invalide.")), void();
                const uint64_t cur = editor_->cursor();
                target = sign > 0 ? cur + v : sign < 0 ? (v > cur ? 0 : cur - v) : v;
            }
            if (*target > size) return QMessageBox::warning(this, tr("Aller à"), tr("Au-delà de la fin du fichier (%1 octets).").arg(size)), void();
            editor_->gotoOffset(*target);
        }
        editor_->setFocus();
    }

    void updateStatus()
    {
        if (messageTimer_->isActive()) return;
        QStringList parts;
        const uint64_t c = editor_->cursor();
        parts << (doc_->isMemory() ? tr("Adresse : %1") : tr("Décalage : %1")).arg(where(doc_, c));
        if (editor_->hasSelection()) {
            const uint64_t b = editor_->selectionBegin(), e = editor_->selectionEnd();
            parts << tr("Sélection : %1 – %2 (%3 octets)").arg(hexNum(b), hexNum(e - 1)).arg(e - b);
        }
        if (!doc_->isMemory()) {
            parts << tr("Taille : %1 octets").arg(doc_->source().size());
            parts << (editor_->insertMode() ? tr("INS") : tr("RFP"));
        }
        if (doc_->history().modifiedCount()) parts << tr("%n octet(s) modifié(s)", nullptr, static_cast<int>(doc_->history().modifiedCount()));
        status_->setText(parts.join(QStringLiteral("   ·   ")));
    }

    Workspace& ws_;
    HexDocument* doc_;
    HexEditor* editor_;
    QWidget* explorer_ = nullptr;
    QLineEdit* goto_ = nullptr;
    QLabel* status_;
    QTimer* messageTimer_;
};

} // namespace

QWidget* createHexPane(Workspace& ws, HexDocument* doc) { return new EditorPane(ws, doc, false); }

// ====================================================================== HexHub

HexHub::HexHub(Workspace& ws) : QObject(&ws), ws_(ws) { setObjectName("HexHub"); }

HexHub* HexHub::of(Workspace& ws)
{
    if (auto* h = ws.findChild<HexHub*>("HexHub", Qt::FindDirectChildrenOnly)) return h;
    auto* h = new HexHub(ws);
    // Autre processus : l'historique de la mémoire ne vaut plus.
    connect(&ws, &Workspace::processChanged, h, [h] {
        if (h->memory_) {
            h->memory_->history().clear();
            h->memory_->setTemplate(nullptr);
            h->memory_->setHits({}, 0);
        }
    });
    return h;
}

void HexHub::connectDocument(HexDocument* doc)
{
    connect(doc, &HexDocument::changed, this, [this, doc] {
        if (active_ && active_->document() == doc) emit dataChanged();
    });
    connect(doc, &HexDocument::dirtyChanged, this, &HexHub::documentsChanged);
}

HexDocument* HexHub::memory()
{
    if (!memory_) {
        memory_ = new HexDocument(std::make_unique<ProcessSource>(ws_.process()), this);
        connectDocument(memory_);
    }
    return memory_;
}

QList<HexDocument*> HexHub::documents()
{
    QList<HexDocument*> all{memory()};
    all += files_;
    return all;
}

HexDocument* HexHub::openFile(const QString& path, QString* error)
{
    const QString abs = QFileInfo(path).absoluteFilePath();
    for (auto* d : files_)
        if (d->path() == abs) {
            showDocument(d);
            return d;
        }
    std::string err;
    auto src = FileSource::open(abs.toStdString(), &err, !QFileInfo(abs).isWritable());
    if (!src) {
        if (error) *error = QString::fromStdString(err);
        return nullptr;
    }
    auto* doc = new HexDocument(std::move(src), this);
    files_.append(doc);
    connectDocument(doc);
    QSettings s;
    QStringList recent = s.value("hex/recent").toStringList();
    recent.removeAll(abs);
    recent.prepend(abs);
    s.setValue("hex/recent", recent.mid(0, 10));
    emit documentOpened(doc);
    emit documentsChanged();
    showDocument(doc);
    return doc;
}

HexDocument* HexHub::newDocument(const QString& name, const QByteArray& bytes)
{
    auto* doc = new HexDocument(FileSource::fromBytes((name.isEmpty() ? tr("Sans titre %1").arg(++untitled_) : name).toStdString(),
                                                      std::vector<uint8_t>(bytes.begin(), bytes.end())),
                                this);
    files_.append(doc);
    connectDocument(doc);
    emit documentOpened(doc);
    emit documentsChanged();
    showDocument(doc);
    return doc;
}

bool HexHub::saveDocument(HexDocument* doc, QWidget* parent, bool saveAs)
{
    QString path = doc->path();
    if (saveAs || path.isEmpty()) {
        path = QFileDialog::getSaveFileName(parent, tr("Enregistrer sous"), path.isEmpty() ? doc->name() : path);
        if (path.isEmpty()) return false;
    }
    QString err;
    const Progress progress = doc->file() && doc->file()->streamed() ? modalProgress(parent, tr("Enregistrement de « %1 »…").arg(doc->name())) : Progress{};
    const bool ok = path == doc->path() ? doc->save(&err, progress) : doc->saveAs(path, &err, progress);
    if (!ok) {
        if (!err.isEmpty()) QMessageBox::warning(parent, tr("Enregistrer"), err); // vide : arrêté par l'utilisateur
        return false;
    }
    emit documentsChanged();
    return true;
}

bool HexHub::saveActive(QWidget* parent)
{
    HexDocument* doc = active_ && active_->document() != memory_ ? active_->document() : nullptr;
    for (const auto& e : editors_)
        if (!doc && e && e->isVisible() && e->document() != memory_ && files_.contains(e->document())) doc = e->document();
    return doc && saveDocument(doc, parent);
}

bool HexHub::closeDocument(HexDocument* doc, QWidget* parent)
{
    if (!doc || doc == memory_) return false;
    if (doc->dirty()) {
        const auto r = QMessageBox::question(parent, tr("Fermer"), tr("« %1 » a été modifié. Enregistrer les modifications ?").arg(doc->name()),
                                             QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel);
        if (r == QMessageBox::Cancel) return false;
        if (r == QMessageBox::Save && !saveDocument(doc, parent)) return false;
    }
    emit documentClosing(doc);
    files_.removeAll(doc);
    if (active_ && active_->document() == doc) setActive(nullptr);
    doc->deleteLater();
    emit documentsChanged();
    return true;
}

bool HexHub::confirmCloseAll(QWidget* parent)
{
    for (auto* d : files_)
        if (d->dirty()) {
            showDocument(d);
            const auto r = QMessageBox::question(parent, tr("Quitter"), tr("« %1 » a été modifié. Enregistrer les modifications ?").arg(d->name()),
                                                 QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel);
            if (r == QMessageBox::Cancel) return false;
            if (r == QMessageBox::Save && !saveDocument(d, parent)) return false;
        }
    return true;
}

void HexHub::registerEditor(HexEditor* e)
{
    editors_.append(e);
    connect(e, &HexEditor::activated, this, &HexHub::setActive);
    connect(e, &HexEditor::cursorChanged, this, [this, e] {
        if (e == active_) emit cursorChanged();
    });
    connect(e, &HexEditor::selectionChanged, this, [this, e] {
        if (e == active_) emit cursorChanged();
    });
    connect(e, &HexEditor::findRequested, this, &HexHub::requestFind);
    connect(e, &HexEditor::findNextRequested, this, &HexHub::findNextRequested);
    connect(e, &HexEditor::openAsDocument, this, [this](const QString& name, const QByteArray& bytes) { newDocument(name, bytes); });
    // Pendant destroyed, l'objet n'est plus un HexEditor : comparé comme QObject, sans conversion vers HexEditor*.
    const QObject* gone = e;
    connect(e, &QObject::destroyed, this, [this, gone] {
        editors_.removeAll(nullptr);
        if (!active_ || static_cast<const QObject*>(active_.get()) == gone) setActive(nullptr);
    });
    if (!active_) setActive(e);
}

void HexHub::setActive(HexEditor* e)
{
    if (active_ == e) return;
    active_ = e;
    emit activeChanged(e);
    emit cursorChanged();
}

HexEditor* HexHub::editorFor(HexDocument* doc) const
{
    if (active_ && active_->document() == doc) return active_;
    for (const auto& e : editors_)
        if (e && e->document() == doc) return e;
    return nullptr;
}

void HexHub::showDocument(HexDocument* doc)
{
    emit showRequested(doc);
    emit ws_.toolRequested(doc == memory_ ? QStringLiteral("hex") : QStringLiteral("hexfiles"));
    if (auto* e = editorFor(doc)) setActive(e);
}

void HexHub::requestFind(const QString& hexPattern)
{
    emit ws_.toolRequested(QStringLiteral("hexsearch"));
    emit findRequested(hexPattern);
}

// ====================================================================== mémoire

QWidget* createHexMemoryTool(Workspace& ws)
{
    HexHub* hub = HexHub::of(ws);
    auto* pane = new EditorPane(ws, hub->memory());
    HexEditor* ed = pane->editor();
    QObject::connect(&ws, &Workspace::dataRequested, ed, [ed](uint64_t a) {
        ed->gotoOffset(a);
        ed->setFocus();
    });
    QObject::connect(&ws, &Workspace::processChanged, ed, [ed, &ws] {
        ed->forgetStops();
        if (ws.isOpen()) ed->gotoOffset(ws.defaultCodeAddress());
        ed->viewport()->update();
    });
    QObject::connect(&ws, &Workspace::stopStateChanged, ed, [ed, &ws, shown = uint64_t(0)]() mutable {
        const auto stop = ws.stopped() ? ws.debugger()->lastStop() : std::nullopt;
        if (stop && stop->sequence != shown) {
            shown = stop->sequence;
            ed->programStopped();
        }
        ed->viewport()->update();
    });
    QObject::connect(&ws, &Workspace::debugStateChanged, ed, [ed, &ws] {
        if (!ws.stopped()) ed->programRunning();
    });
    // Pointeur en mémoire (aligné) : ce qu'il vise.
    ed->setPreviewProvider([&ws](uint64_t at) -> QString {
        const bool is64 = ws.process().is64Bit();
        const size_t size = is64 ? 8 : 4;
        uint64_t target = 0;
        if (!ws.process().readExact(at & ~uint64_t(size - 1), &target, size)) return {};
        const QString preview = previewAddress(ws.process(), ws.symbols(), [&ws](uint64_t a) { return ws.analysis(a); }, target, is64);
        return preview.isEmpty() ? QString() : QStringLiteral("→ ") + preview;
    });
    QObject::connect(hub, &HexHub::showRequested, ed, [ed, hub](HexDocument* d) {
        if (d == hub->memory()) ed->setFocus();
    });
    QObject::connect(ed, &HexEditor::showCode, &ws, &Workspace::codeRequested);
    QObject::connect(ed, &HexEditor::labBytes, &ws, &Workspace::labBytesRequested);
    QObject::connect(ed, &HexEditor::watch, &ws, &Workspace::watchRequested);
    QObject::connect(ed, &HexEditor::dissect, &ws, [&ws](uint64_t a) { emit ws.dissectRequested(QString::fromStdString(cm::hexAddress(a))); });
    QObject::connect(ed, &HexEditor::addToTable, &ws, [&ws](uint64_t a, cm::ValueType t) {
        ws.addEntry(QObject::tr("Sans description"), QString::fromStdString(cm::hexAddress(a)), t);
    });
    QObject::connect(ed, &HexEditor::dataBreakpoint, &ws, [&ws](uint64_t a, cm::WatchKind k) { ws.addBreakpoint(a, k, 4, true); });
    if (ws.isOpen()) ed->gotoOffset(ws.defaultCodeAddress());
    return pane;
}

// ====================================================================== fichiers

namespace {

class FilesTool : public QWidget {
public:
    explicit FilesTool(Workspace& ws) : ws_(ws), hub_(HexHub::of(ws))
    {
        setAcceptDrops(true);
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);
        QHBoxLayout* bar = nullptr;
        lay->addWidget(stripWidget(bar));
        auto* newB = toolButton("new", tr("Nouveau document"));
        auto* openB = toolButton("open", tr("Ouvrir un fichier… (Ctrl+Maj+H)"));
        auto* recentB = toolButton("history", tr("Fichiers récents"));
        recentB->setPopupMode(QToolButton::InstantPopup);
        auto* recent = new QMenu(recentB);
        recentB->setMenu(recent);
        saveB_ = toolButton("save", tr("Enregistrer (Ctrl+S)"));
        saveAsB_ = new QToolButton;
        saveAsB_->setText(tr("Enregistrer sous…"));
        saveAsB_->setAutoRaise(true);
        for (QWidget* w : std::initializer_list<QWidget*>{newB, openB, recentB, saveB_, saveAsB_}) bar->addWidget(w);
        bar->addStretch(1);
        auto* hint = new QLabel(tr("Déposez des fichiers ici"));
        hint->setObjectName("Faint");
        bar->addWidget(hint);
        tabs_ = new QTabWidget;
        tabs_->setTabsClosable(true);
        tabs_->setMovable(true);
        tabs_->setDocumentMode(true);
        tabs_->tabBar()->setDrawBase(false);
        lay->addWidget(tabs_, 1);
        empty_ = new QWidget;
        auto* emptyLay = new QVBoxLayout(empty_);
        auto* emptyText = new QLabel(tr("Aucun fichier ouvert.\nDéposez un fichier ici, ou :"));
        emptyText->setAlignment(Qt::AlignCenter);
        emptyText->setObjectName("Dim");
        auto* emptyOpen = new QPushButton(icon("open"), tr("Ouvrir un fichier…"));
        emptyOpen->setObjectName("HexOpenFile");
        emptyOpen->setToolTip(tr("Ouvrir un fichier… (Ctrl+Maj+H)"));
        auto* emptyNew = new QPushButton(icon("new"), tr("Nouveau document"));
        auto* emptyButtons = new QHBoxLayout;
        emptyButtons->setSpacing(8);
        emptyButtons->addStretch(1);
        emptyButtons->addWidget(emptyOpen);
        emptyButtons->addWidget(emptyNew);
        emptyButtons->addStretch(1);
        emptyLay->addStretch(1);
        emptyLay->addWidget(emptyText);
        emptyLay->addSpacing(8);
        emptyLay->addLayout(emptyButtons);
        emptyLay->addStretch(1);
        connect(emptyOpen, &QPushButton::clicked, this, &FilesTool::openDialog);
        connect(emptyNew, &QPushButton::clicked, this, [this] { hub_->newDocument({}, {}); });
        lay->addWidget(empty_, 1);

        connect(newB, &QToolButton::clicked, this, [this] { hub_->newDocument({}, {}); });
        connect(openB, &QToolButton::clicked, this, &FilesTool::openDialog);
        connect(recent, &QMenu::aboutToShow, this, [this, recent] {
            recent->clear();
            for (const QString& p : QSettings().value("hex/recent").toStringList())
                recent->addAction(p, this, [this, p] { open(p); });
            if (recent->isEmpty()) recent->addAction(tr("(aucun)"))->setEnabled(false);
        });
        connect(saveB_, &QToolButton::clicked, this, [this] {
            if (auto* d = current()) hub_->saveDocument(d, this);
        });
        connect(saveAsB_, &QToolButton::clicked, this, [this] {
            if (auto* d = current()) hub_->saveDocument(d, this, true);
        });
        // Ctrl+S : action de la fenêtre principale, active quand le focus est dans l'éditeur hexa.
        connect(tabs_, &QTabWidget::tabCloseRequested, this, [this](int i) {
            if (auto* p = pane(i)) hub_->closeDocument(p->document(), this);
        });
        connect(tabs_, &QTabWidget::currentChanged, this, [this] {
            if (auto* p = pane(tabs_->currentIndex())) hub_->setActive(p->editor());
            updateState();
        });
        connect(hub_, &HexHub::documentOpened, this, &FilesTool::addDocument);
        connect(hub_, &HexHub::documentClosing, this, [this](HexDocument* d) {
            for (int i = 0; i < tabs_->count(); ++i)
                if (pane(i)->document() == d) {
                    QWidget* w = tabs_->widget(i);
                    tabs_->removeTab(i);
                    w->deleteLater();
                    break;
                }
            updateState();
        });
        connect(hub_, &HexHub::showRequested, this, [this](HexDocument* d) {
            for (int i = 0; i < tabs_->count(); ++i)
                if (pane(i)->document() == d) {
                    tabs_->setCurrentIndex(i);
                    pane(i)->editor()->setFocus();
                }
        });
        connect(hub_, &HexHub::documentsChanged, this, &FilesTool::updateState);
        for (auto* d : hub_->files()) addDocument(d);
        updateState();
    }

protected:
    void dragEnterEvent(QDragEnterEvent* e) override
    {
        if (e->mimeData()->hasUrls()) e->acceptProposedAction();
    }
    void dropEvent(QDropEvent* e) override
    {
        for (const QUrl& u : e->mimeData()->urls())
            if (u.isLocalFile()) open(u.toLocalFile());
    }

private:
    EditorPane* pane(int i) const { return static_cast<EditorPane*>(tabs_->widget(i)); }
    HexDocument* current() const { return tabs_->count() ? pane(tabs_->currentIndex())->document() : nullptr; }

    void openDialog()
    {
        const QStringList paths = QFileDialog::getOpenFileNames(this, tr("Ouvrir dans l'éditeur hexa"), QSettings().value("hex/lastDir").toString());
        for (const QString& p : paths) open(p);
        if (!paths.isEmpty()) QSettings().setValue("hex/lastDir", QFileInfo(paths.first()).absolutePath());
    }

    void open(const QString& path)
    {
        QString err;
        if (!hub_->openFile(path, &err)) QMessageBox::warning(this, tr("Ouvrir"), QStringLiteral("%1\n\n%2").arg(path, err));
    }

    void addDocument(HexDocument* d)
    {
        auto* p = new EditorPane(ws_, d);
        const int i = tabs_->addTab(p, icon("file"), d->title());
        tabs_->setTabToolTip(i, d->path().isEmpty() ? d->name() : d->path());
        tabs_->setCurrentIndex(i);
        connect(d, &HexDocument::dirtyChanged, this, &FilesTool::updateState);
        updateState();
    }

    void updateState()
    {
        for (int i = 0; i < tabs_->count(); ++i) {
            tabs_->setTabText(i, pane(i)->document()->title());
            tabs_->setTabToolTip(i, pane(i)->document()->path().isEmpty() ? pane(i)->document()->name() : pane(i)->document()->path());
        }
        const bool any = tabs_->count() > 0;
        tabs_->setVisible(any);
        empty_->setVisible(!any);
        saveB_->setEnabled(any);
        saveAsB_->setEnabled(any);
    }

    Workspace& ws_;
    HexHub* hub_;
    QTabWidget* tabs_;
    QWidget* empty_;
    QToolButton* saveB_;
    QToolButton* saveAsB_;
};

} // namespace

QWidget* createHexFilesTool(Workspace& ws) { return new FilesTool(ws); }

// ====================================================================== inspecteur

namespace {

QString inspectorLabel(const std::string& id)
{
    static const QHash<QString, QString> labels = {
        {"bin", QObject::tr("Binaire")}, {"u8", "uint8"}, {"i8", "int8"}, {"u16", "uint16"}, {"i16", "int16"}, {"u24", "uint24"},
        {"i24", "int24"}, {"u32", "uint32"}, {"i32", "int32"}, {"u64", "uint64"}, {"i64", "int64"},
        {"f16", QObject::tr("float16 (demi)")}, {"f32", "float"}, {"f64", "double"}, {"char", QObject::tr("Caractère ASCII")},
        {"utf8", QObject::tr("Caractère UTF-8")}, {"utf16", QObject::tr("Caractère UTF-16")}, {"str8", QObject::tr("Chaîne (C)")},
        {"str16", QObject::tr("Chaîne UTF-16")}, {"uleb", "uLEB128"}, {"sleb", "sLEB128"},
        {"time32", QObject::tr("time_t 32 bits")}, {"time64", QObject::tr("time_t 64 bits")}, {"filetime", "FILETIME"},
        {"dosdate", QObject::tr("Date DOS")}, {"dostime", QObject::tr("Heure DOS")}, {"guid", "GUID"},
        {"rgba", QObject::tr("Couleur RGBA")}, {"rgb565", "RGB565"}};
    return labels.value(QString::fromStdString(id), QString::fromStdString(id));
}

class InspectorTool : public QWidget {
public:
    explicit InspectorTool(Workspace& ws) : hub_(HexHub::of(ws))
    {
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);
        QHBoxLayout* bar = nullptr;
        lay->addWidget(stripWidget(bar));
        big_ = new QCheckBox(tr("Gros-boutiste"));
        hexInts_ = new QCheckBox(tr("Entiers en hexa"));
        QSettings s;
        big_->setChecked(s.value("hex/inspectorBig", false).toBool());
        hexInts_->setChecked(s.value("hex/inspectorHex", false).toBool());
        bar->addWidget(big_);
        bar->addWidget(hexInts_);
        bar->addStretch(1);
        where_ = new QLabel;
        where_->setObjectName("Dim");
        bar->addWidget(where_);
        table_ = new QTableWidget(0, 2);
        table_->setHorizontalHeaderLabels({tr("Type"), tr("Valeur")});
        table_->horizontalHeader()->setStretchLastSection(true);
        table_->horizontalHeader()->resizeSection(0, 140);
        table_->verticalHeader()->hide();
        table_->verticalHeader()->setDefaultSectionSize(table_->fontMetrics().height() + 6);
        table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table_->setToolTip(tr("Clic : sélectionne les octets lus. Double-clic sur une valeur modifiable : la changer."));
        lay->addWidget(table_, 1);
        connect(big_, &QCheckBox::toggled, this, [this](bool on) {
            QSettings().setValue("hex/inspectorBig", on);
            refresh();
        });
        connect(hexInts_, &QCheckBox::toggled, this, [this](bool on) {
            QSettings().setValue("hex/inspectorHex", on);
            refresh();
        });
        connect(hub_, &HexHub::cursorChanged, this, &InspectorTool::refresh);
        connect(hub_, &HexHub::dataChanged, this, &InspectorTool::refresh);
        connect(hub_, &HexHub::activeChanged, this, &InspectorTool::refresh);
        connect(table_, &QTableWidget::cellClicked, this, [this](int r) {
            HexEditor* e = hub_->active();
            const int size = table_->item(r, 0)->data(Qt::UserRole + 1).toInt();
            if (e && size > 0) {
                const uint64_t at = at_;
                QSignalBlocker b(hub_);
                e->selectRange(at, at + static_cast<uint64_t>(size));
            }
        });
        connect(table_, &QTableWidget::cellDoubleClicked, this, &InspectorTool::edit);
        // Mémoire : valeurs vivantes.
        auto* t = new QTimer(this);
        connect(t, &QTimer::timeout, this, [this] {
            if (isVisible() && hub_->active() && hub_->active()->document()->isMemory()) refresh();
        });
        t->start(500);
        refresh();
    }

private:
    void refresh()
    {
        HexEditor* e = hub_->active();
        if (!e) {
            table_->setRowCount(0);
            where_->setText(tr("Aucun éditeur actif"));
            return;
        }
        at_ = e->hasSelection() ? e->selectionBegin() : e->cursor();
        where_->setText(where(e->document(), at_));
        const auto rows = inspect(e->document()->source(), at_, big_->isChecked(), hexInts_->isChecked());
        if (table_->rowCount() != static_cast<int>(rows.size())) table_->setRowCount(static_cast<int>(rows.size()));
        for (int r = 0; r < static_cast<int>(rows.size()); ++r) {
            const auto& row = rows[static_cast<size_t>(r)];
            auto* name = table_->item(r, 0);
            if (!name) {
                name = new QTableWidgetItem;
                table_->setItem(r, 0, name);
                table_->setItem(r, 1, new QTableWidgetItem);
                table_->item(r, 1)->setFont(theme::monospaceFont());
            }
            name->setText(inspectorLabel(row.id));
            name->setData(Qt::UserRole, QString::fromStdString(row.id));
            name->setData(Qt::UserRole + 1, row.size);
            name->setData(Qt::UserRole + 2, row.editable);
            name->setForeground(row.editable ? theme::surfaces().Text : theme::surfaces().TextDim);
            auto* v = table_->item(r, 1);
            v->setText(row.value.empty() ? QStringLiteral("—") : QString::fromStdString(row.value));
            v->setForeground(row.value.empty() ? theme::surfaces().TextFaint : theme::surfaces().Text);
        }
    }

    void edit(int r)
    {
        HexEditor* e = hub_->active();
        if (!e || !table_->item(r, 0)->data(Qt::UserRole + 2).toBool()) return;
        const std::string id = table_->item(r, 0)->data(Qt::UserRole).toString().toStdString();
        bool ok = false;
        const QString text = QInputDialog::getText(this, tr("Modifier la valeur"), tr("Nouvelle valeur (%1) :").arg(table_->item(r, 0)->text()),
                                                   QLineEdit::Normal, table_->item(r, 1)->text(), &ok);
        if (!ok) return;
        std::string err;
        auto bytes = encodeValue(id, text.trimmed().toStdString(), big_->isChecked(), &err);
        if (!bytes) return QMessageBox::warning(this, tr("Modifier la valeur"), QString::fromStdString(err)), void();
        QString werr;
        if (!e->document()->overwrite(at_, *bytes, &werr)) QMessageBox::warning(this, tr("Modifier la valeur"), werr);
    }

    HexHub* hub_;
    QCheckBox* big_;
    QCheckBox* hexInts_;
    QLabel* where_;
    QTableWidget* table_;
    uint64_t at_ = 0;
};

} // namespace

QWidget* createInspectorTool(Workspace& ws) { return new InspectorTool(ws); }

// ====================================================================== signets

namespace {

bool editBookmark(QWidget* parent, HexDocument::Bookmark& b)
{
    QDialog dlg(parent);
    dlg.setWindowTitle(QObject::tr("Signet"));
    auto* form = new QFormLayout(&dlg);
    auto* name = new QLineEdit(b.name);
    auto* begin = new QLineEdit(hexNum(b.begin));
    auto* size = new QLineEdit(QString::number(b.size));
    auto* comment = new QLineEdit(b.comment);
    auto* color = new QPushButton;
    QColor chosen = b.color.isValid() ? b.color : theme::Accent;
    auto paint = [color, &chosen] { color->setStyleSheet(QStringLiteral("background:%1; min-width:60px").arg(chosen.name())); };
    paint();
    QObject::connect(color, &QPushButton::clicked, &dlg, [&] {
        const QColor c = QColorDialog::getColor(chosen, &dlg);
        if (c.isValid()) {
            chosen = c;
            paint();
        }
    });
    form->addRow(QObject::tr("Nom :"), name);
    form->addRow(QObject::tr("Début (hexa) :"), begin);
    form->addRow(QObject::tr("Taille (octets) :"), size);
    form->addRow(QObject::tr("Commentaire :"), comment);
    form->addRow(QObject::tr("Couleur :"), color);
    auto* bb = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    form->addRow(bb);
    QObject::connect(bb, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    QObject::connect(bb, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    if (dlg.exec() != QDialog::Accepted) return false;
    QString bt = begin->text().trimmed().toLower();
    if (bt.startsWith("0x")) bt = bt.mid(2);
    bool ok1 = false, ok2 = false;
    const uint64_t nb = bt.toULongLong(&ok1, 16);
    const uint64_t ns = size->text().trimmed().toULongLong(&ok2);
    if (!ok1 || !ok2 || !ns) {
        QMessageBox::warning(parent, QObject::tr("Signet"), QObject::tr("Début ou taille invalide."));
        return false;
    }
    b.name = name->text();
    b.begin = nb;
    b.size = ns;
    b.comment = comment->text();
    b.color = chosen;
    return true;
}

class BookmarksTool : public QWidget {
public:
    explicit BookmarksTool(Workspace& ws) : hub_(HexHub::of(ws))
    {
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);
        QHBoxLayout* bar = nullptr;
        lay->addWidget(stripWidget(bar));
        auto* add = toolButton("add", tr("Signet sur la sélection (Ctrl+B dans l'éditeur)"));
        auto* edit = toolButton("note", tr("Modifier"));
        auto* del = toolButton("close", tr("Supprimer"));
        bar->addWidget(add);
        bar->addWidget(edit);
        bar->addWidget(del);
        bar->addStretch(1);
        docLabel_ = new QLabel;
        docLabel_->setObjectName("Dim");
        bar->addWidget(docLabel_);
        tree_ = new QTreeWidget;
        tree_->setAccessibleName(tr("Signets"));
        tree_->setHeaderLabels({tr("Nom"), tr("Début"), tr("Taille"), tr("Valeur"), tr("Commentaire")});
        tree_->setRootIsDecorated(false);
        tree_->setUniformRowHeights(true);
        tree_->header()->resizeSection(0, 160);
        tree_->header()->resizeSection(1, 130);
        tree_->header()->resizeSection(2, 70);
        tree_->header()->resizeSection(3, 200);
        lay->addWidget(tree_, 1);
        connect(add, &QToolButton::clicked, this, [this] {
            if (auto* e = hub_->active()) e->addBookmarkForSelection();
        });
        connect(edit, &QToolButton::clicked, this, [this] { editCurrent(); });
        connect(tree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* it, int col) {
            if (col == 0 || col == 4) return editCurrent();
            select(it);
        });
        connect(tree_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* it) { select(it); });
        connect(del, &QToolButton::clicked, this, [this] {
            if (auto* it = tree_->currentItem(); it && doc_) doc_->removeBookmark(tree_->indexOfTopLevelItem(it));
        });
        connect(hub_, &HexHub::activeChanged, this, &BookmarksTool::follow);
        connect(hub_, &HexHub::dataChanged, this, &BookmarksTool::rebuild);
        follow();
    }

private:
    void follow()
    {
        HexEditor* e = hub_->active();
        HexDocument* d = e ? e->document() : nullptr;
        if (d == doc_) return;
        if (doc_) disconnect(doc_, nullptr, this, nullptr);
        doc_ = d;
        if (doc_) connect(doc_, &HexDocument::bookmarksChanged, this, &BookmarksTool::rebuild);
        rebuild();
    }

    void rebuild()
    {
        tree_->clear();
        docLabel_->setText(doc_ ? doc_->name() : tr("Aucun document"));
        if (!doc_) return;
        for (const auto& b : doc_->bookmarks()) {
            auto* it = new QTreeWidgetItem(tree_);
            QPixmap sw(10, 10);
            sw.fill(b.color.isValid() ? b.color : theme::Accent);
            it->setIcon(0, QIcon(sw));
            it->setText(0, b.name);
            it->setText(1, where(doc_, b.begin));
            it->setText(2, QString::number(b.size));
            const auto bytes = doc_->read(b.begin, static_cast<size_t>(std::min<uint64_t>(b.size, 16)));
            it->setText(3, QString::fromStdString(formatBytes(bytes, CopyFormat::HexSpaced)) + (b.size > 16 ? QStringLiteral(" …") : QString()));
            it->setText(4, b.comment);
            it->setFont(3, monospaceFont());
        }
    }

    void select(QTreeWidgetItem* it)
    {
        if (!doc_ || !it) return;
        const auto& b = doc_->bookmarks().at(tree_->indexOfTopLevelItem(it));
        if (HexEditor* e = hub_->editorFor(doc_)) e->selectRange(b.begin, b.begin + b.size);
    }

    void editCurrent()
    {
        auto* it = tree_->currentItem();
        if (!doc_ || !it) return;
        const int i = tree_->indexOfTopLevelItem(it);
        auto b = doc_->bookmarks().at(i);
        if (editBookmark(this, b)) doc_->updateBookmark(i, b);
    }

    HexHub* hub_;
    HexDocument* doc_ = nullptr;
    QTreeWidget* tree_;
    QLabel* docLabel_;
};

} // namespace

QWidget* createBookmarksTool(Workspace& ws) { return new BookmarksTool(ws); }

// ====================================================================== informations

namespace {

// Courbe d'entropie par bloc (0 à 8 bits par octet) ; clic : aller au bloc.
class EntropyChart : public QWidget {
public:
    std::vector<double> values;
    uint64_t begin = 0, blockSize = 1;
    std::function<void(uint64_t)> clicked;
    EntropyChart() { setMinimumHeight(90); setCursor(Qt::PointingHandCursor); }

protected:
    void paintEvent(QPaintEvent*) override
    {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        p.fillRect(rect(), theme::surfaces().PanelAlt);
        const QRectF r = QRectF(rect()).adjusted(4, 6, -4, -14);
        p.setPen(theme::surfaces().BorderSoft);
        for (double y : {0.0, 0.5, 1.0}) p.drawLine(QPointF(r.left(), r.top() + r.height() * y), QPointF(r.right(), r.top() + r.height() * y));
        p.setPen(theme::surfaces().TextFaint);
        p.drawText(QRectF(r.left(), r.bottom() + 1, r.width(), 13), Qt::AlignLeft, tr("entropie (0 – 8 bits/octet)"));
        if (values.empty()) return;
        QPainterPath path;
        const double n = static_cast<double>(values.size());
        for (size_t i = 0; i < values.size(); ++i) {
            const double x = r.left() + r.width() * (static_cast<double>(i) + 0.5) / n;
            const double y = r.bottom() - r.height() * values[i] / 8.0;
            if (!i) path.moveTo(x, y);
            else path.lineTo(x, y);
        }
        QPainterPath area = path;
        area.lineTo(r.right(), r.bottom());
        area.lineTo(r.left(), r.bottom());
        QColor fill = theme::Accent;
        fill.setAlpha(60);
        p.fillPath(area, fill);
        p.setPen(QPen(theme::Accent, 1.5));
        p.drawPath(path);
    }
    void mousePressEvent(QMouseEvent* e) override
    {
        if (values.empty() || !clicked) return;
        const double f = std::clamp((e->position().x() - 4) / std::max(1.0, width() - 8.0), 0.0, 0.999);
        clicked(begin + static_cast<uint64_t>(f * static_cast<double>(values.size())) * blockSize);
    }
};

// Histogramme des 256 valeurs d'octet (échelle logarithmique).
class ByteHistogram : public QWidget {
public:
    std::array<uint64_t, 256> counts{};
    ByteHistogram() { setMinimumHeight(70); setMouseTracking(true); }

protected:
    void paintEvent(QPaintEvent*) override
    {
        QPainter p(this);
        p.fillRect(rect(), theme::surfaces().PanelAlt);
        const QRectF r = QRectF(rect()).adjusted(4, 6, -4, -14);
        p.setPen(theme::surfaces().TextFaint);
        p.drawText(QRectF(r.left(), r.bottom() + 1, r.width(), 13), Qt::AlignLeft, tr("répartition des octets 00 – FF (log)"));
        uint64_t mx = 0;
        for (auto c : counts) mx = std::max(mx, c);
        if (!mx) return;
        const double lm = std::log1p(static_cast<double>(mx));
        const double w = r.width() / 256.0;
        for (int i = 0; i < 256; ++i) {
            const double h = r.height() * std::log1p(static_cast<double>(counts[static_cast<size_t>(i)])) / lm;
            QColor c = i == 0 ? theme::surfaces().TextFaint : (i >= 0x20 && i < 0x7F) ? theme::Accent : theme::code::Call;
            p.fillRect(QRectF(r.left() + i * w, r.bottom() - h, std::max(1.0, w - 0.3), h), c);
        }
    }
    bool event(QEvent* e) override
    {
        if (e->type() == QEvent::ToolTip) {
            auto* he = static_cast<QHelpEvent*>(e);
            const int i = std::clamp(static_cast<int>((he->pos().x() - 4) * 256.0 / std::max(1, width() - 8)), 0, 255);
            QToolTip::showText(he->globalPos(), QStringLiteral("%1 : %2").arg(i, 2, 16, QLatin1Char('0')).arg(counts[static_cast<size_t>(i)]).toUpper(), this);
            return true;
        }
        return QWidget::event(e);
    }
};

class InfoTool : public QWidget {
public:
    explicit InfoTool(Workspace& ws) : hub_(HexHub::of(ws))
    {
        auto* outer = new QVBoxLayout(this);
        outer->setContentsMargins(0, 0, 0, 0);
        outer->setSpacing(0);
        QHBoxLayout* bar = nullptr;
        outer->addWidget(stripWidget(bar));
        scope_ = new QComboBox;
        scope_->addItems({tr("Document entier (mémoire : région du curseur)"), tr("Sélection")});
        auto* run = new QPushButton(icon("analyze"), tr("Analyser"));
        auto* scopeLabel = new QLabel(tr("Portée :"));
        scopeLabel->setBuddy(scope_);
        bar->addWidget(scopeLabel);
        bar->addWidget(scope_, 1);
        bar->addWidget(run);
        auto* scroll = new QScrollArea;
        scroll->setWidgetResizable(true);
        scroll->setFrameShape(QFrame::NoFrame);
        auto* body = new QWidget;
        auto* lay = new QVBoxLayout(body);
        auto* form = new QFormLayout;
        docL_ = new QLabel;
        typeL_ = new QLabel;
        rangeL_ = new QLabel;
        entL_ = new QLabel;
        statsL_ = new QLabel;
        for (auto* l : {docL_, typeL_, rangeL_, entL_, statsL_}) l->setTextInteractionFlags(Qt::TextSelectableByMouse);
        form->addRow(tr("Document :"), docL_);
        form->addRow(tr("Type détecté :"), typeL_);
        form->addRow(tr("Plage analysée :"), rangeL_);
        form->addRow(tr("Entropie :"), entL_);
        form->addRow(tr("Contenu :"), statsL_);
        lay->addLayout(form);
        chart_ = new EntropyChart;
        hist_ = new ByteHistogram;
        lay->addWidget(chart_);
        lay->addWidget(hist_);
        hashes_ = new QTableWidget(0, 2);
        hashes_->setHorizontalHeaderLabels({tr("Somme"), tr("Valeur (double-clic : copier)")});
        hashes_->horizontalHeader()->setStretchLastSection(true);
        hashes_->verticalHeader()->hide();
        hashes_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        hashes_->setMinimumHeight(190);
        hashes_->setFont(monospaceFont());
        lay->addWidget(hashes_);
        lay->addStretch(1);
        scroll->setWidget(body);
        outer->addWidget(scroll, 1);
        chart_->clicked = [this](uint64_t at) {
            if (HexEditor* e = hub_->active(); e && e->document() == analyzed_) e->gotoOffset(at);
        };
        connect(run, &QPushButton::clicked, this, &InfoTool::analyze);
        connect(hashes_, &QTableWidget::cellDoubleClicked, this, [this](int r) { QApplication::clipboard()->setText(hashes_->item(r, 1)->text()); });
        connect(hub_, &HexHub::activeChanged, this, &InfoTool::describe);
        describe();
    }

private:
    void describe()
    {
        HexEditor* e = hub_->active();
        docL_->setText(e ? e->document()->name() + (e->document()->isMemory() ? tr(" (mémoire)") : QString()) : tr("Aucun document"));
        if (!e) return;
        uint8_t head[4096];
        uint64_t start = e->document()->source().base();
        if (e->document()->isMemory())
            for (const auto& r : e->document()->source().ranges())
                if (e->cursor() >= r.begin && e->cursor() < r.end) start = r.begin;
        const size_t n = e->document()->source().read(start, head, sizeof head);
        const auto t = detectType(head, n);
        typeL_->setText(t ? QStringLiteral("%1  (%2)").arg(QString::fromStdString(t->name), QString::fromStdString(t->mime)) : tr("inconnu"));
    }

    void analyze()
    {
        HexEditor* e = hub_->active();
        if (!e) return;
        HexDocument* doc = e->document();
        const ByteSource& src = doc->source();
        uint64_t b = src.base(), end = src.end();
        if (scope_->currentIndex() == 1) {
            b = e->selectionBegin();
            end = e->selectionEnd();
        } else if (doc->isMemory()) {
            end = b;
            for (const auto& r : src.ranges())
                if (e->cursor() >= r.begin && e->cursor() < r.end) {
                    b = r.begin;
                    end = r.end;
                }
            if (end == b) return QMessageBox::information(this, tr("Analyser"), tr("Le curseur n'est pas dans une région lisible.")), void();
        }
        if (end <= b) return;
        describe();
        analyzed_ = doc;
        const uint64_t len = end - b;
        rangeL_->setText(tr("%1 – %2 (%3 octets)").arg(where(doc, b), hexNum(end - 1)).arg(len));
        // Lecture par blocs, avec une fenêtre de progression (annulable).
        QProgressDialog progress(tr("Analyse…"), tr("Annuler"), 0, 1000, this);
        progress.setWindowModality(Qt::ApplicationModal);
        progress.setMinimumDuration(300);
        constexpr int kBlocks = 512;
        const uint64_t blockSize = std::max<uint64_t>(1, (len + kBlocks - 1) / kBlocks);
        std::vector<double> ent;
        std::array<uint64_t, 256> counts{};
        QCryptographicHash md5(QCryptographicHash::Md5), sha1(QCryptographicHash::Sha1), sha256(QCryptographicHash::Sha256),
            sha512(QCryptographicHash::Sha512);
        uint32_t crc = 0, adler = 1;
        std::vector<uint8_t> buf;
        constexpr uint64_t kChunk = 1 << 20;
        uint64_t printable = 0;
        for (uint64_t at = b; at < end;) {
            const uint64_t n = std::min<uint64_t>(std::max<uint64_t>(blockSize, std::min<uint64_t>(kChunk, end - at)) / blockSize * blockSize, end - at);
            buf.resize(static_cast<size_t>(std::max<uint64_t>(n, 1)));
            src.read(at, buf.data(), buf.size());
            for (size_t o = 0; o < buf.size(); o += blockSize) {
                const size_t bl = static_cast<size_t>(std::min<uint64_t>(blockSize, buf.size() - o));
                ent.push_back(entropy(buf.data() + o, bl));
            }
            for (uint8_t c : buf) {
                ++counts[c];
                printable += (c >= 0x20 && c < 0x7F) || c == '\n' || c == '\r' || c == '\t';
            }
            const auto* cp = reinterpret_cast<const char*>(buf.data());
            const qsizetype cn = static_cast<qsizetype>(buf.size());
            md5.addData(QByteArrayView(cp, cn));
            sha1.addData(QByteArrayView(cp, cn));
            sha256.addData(QByteArrayView(cp, cn));
            sha512.addData(QByteArrayView(cp, cn));
            crc = crc32(buf.data(), buf.size(), crc);
            adler = adler32(buf.data(), buf.size(), adler);
            at += buf.size();
            progress.setValue(static_cast<int>(1000.0 * static_cast<double>(at - b) / static_cast<double>(len)));
            if (progress.wasCanceled()) return;
        }
        progress.setValue(1000);
        double total = 0;
        for (auto c : counts)
            if (c) {
                const double p = static_cast<double>(c) / static_cast<double>(len);
                total -= p * std::log2(p);
            }
        entL_->setText(tr("%1 bits/octet%2").arg(total, 0, 'f', 3).arg(total > 7.5 ? tr(" — chiffré ou compressé ?") : total < 1 ? tr(" — très répétitif") : QString()));
        statsL_->setText(tr("%1 % d'octets nuls, %2 % de texte imprimable, %3 valeurs différentes")
                             .arg(100.0 * static_cast<double>(counts[0]) / static_cast<double>(len), 0, 'f', 1)
                             .arg(100.0 * static_cast<double>(printable) / static_cast<double>(len), 0, 'f', 1)
                             .arg(std::count_if(counts.begin(), counts.end(), [](uint64_t c) { return c != 0; })));
        chart_->values = ent;
        chart_->begin = b;
        chart_->blockSize = blockSize;
        chart_->update();
        hist_->counts = counts;
        hist_->update();
        const std::pair<QString, QString> rows[] = {
            {"CRC-32", QStringLiteral("%1").arg(crc, 8, 16, QLatin1Char('0')).toUpper()},
            {"Adler-32", QStringLiteral("%1").arg(adler, 8, 16, QLatin1Char('0')).toUpper()},
            {"MD5", QString::fromLatin1(md5.result().toHex())},
            {"SHA-1", QString::fromLatin1(sha1.result().toHex())},
            {"SHA-256", QString::fromLatin1(sha256.result().toHex())},
            {"SHA-512", QString::fromLatin1(sha512.result().toHex())}};
        hashes_->setRowCount(0);
        for (const auto& [name, value] : rows) {
            const int r = hashes_->rowCount();
            hashes_->insertRow(r);
            hashes_->setItem(r, 0, new QTableWidgetItem(name));
            auto* v = new QTableWidgetItem(value);
            v->setToolTip(value);
            hashes_->setItem(r, 1, v);
        }
    }

    HexHub* hub_;
    QComboBox* scope_;
    QLabel *docL_, *typeL_, *rangeL_, *entL_, *statsL_;
    EntropyChart* chart_;
    ByteHistogram* hist_;
    QTableWidget* hashes_;
    QPointer<HexDocument> analyzed_;
};

} // namespace

QWidget* createHexInfoTool(Workspace& ws) { return new InfoTool(ws); }

// ====================================================================== recherche

namespace {

class SearchTool : public QWidget {
public:
    explicit SearchTool(Workspace& ws) : hub_(HexHub::of(ws))
    {
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);
        auto* top = new QWidget;
        top->setObjectName("ToolBarStrip");
        top->setAttribute(Qt::WA_StyledBackground);
        auto* grid = new QFormLayout(top);
        grid->setContentsMargins(8, 6, 8, 6);
        auto* findRow = new QHBoxLayout;
        query_ = new QLineEdit;
        query_->setObjectName("hexSearchQuery");
        query_->setClearButtonEnabled(true);
        query_->setPlaceholderText(tr("DE AD ?? EF, texte, nombre…"));
        kind_ = new QComboBox;
        kind_->setAccessibleName(tr("Type de recherche"));
        kind_->addItems({tr("Hexa (?? = joker)"), tr("Texte (UTF-8)"), tr("Texte UTF-16"), tr("Entier 8 bits"), tr("Entier 16 bits"),
                         tr("Entier 32 bits"), tr("Entier 64 bits"), tr("float"), tr("double"), tr("Blocs communs aux fichiers ouverts")});
        findRow->addWidget(query_, 1);
        findRow->addWidget(kind_);
        auto* queryLabel = new QLabel(tr("Rechercher :"));
        queryLabel->setBuddy(query_);
        grid->addRow(queryLabel, findRow);
        auto* replRow = new QHBoxLayout;
        replace_ = new QLineEdit;
        replace_->setClearButtonEnabled(true);
        replace_->setPlaceholderText(tr("même type que la recherche"));
        replRow->addWidget(replace_, 1);
        auto* replB = new QPushButton(tr("Remplacer"));
        auto* replAllB = new QPushButton(tr("Tout remplacer"));
        replRow->addWidget(replB);
        replRow->addWidget(replAllB);
        auto* replacementLabel = new QLabel(tr("Remplacer par :"));
        replacementLabel->setBuddy(replace_);
        grid->addRow(replacementLabel, replRow);
        auto* optRow = new QHBoxLayout;
        caseB_ = new QCheckBox(tr("Respecter la casse"));
        bigB_ = new QCheckBox(tr("Gros-boutiste"));
        selB_ = new QCheckBox(tr("Dans la sélection"));
        const QSettings settings;
        query_->setText(settings.value("hex/search/query").toString());
        replace_->setText(settings.value("hex/search/replacement").toString());
        kind_->setCurrentIndex(std::clamp(settings.value("hex/search/kind", 0).toInt(), 0, kind_->count() - 1));
        caseB_->setChecked(settings.value("hex/search/caseSensitive", false).toBool());
        bigB_->setChecked(settings.value("hex/search/bigEndian", false).toBool());
        selB_->setChecked(settings.value("hex/search/selection", false).toBool());
        optRow->addWidget(caseB_);
        optRow->addWidget(bigB_);
        optRow->addWidget(selB_);
        // Non mémorisés : une recherche approchée laissée active par mégarde rendrait la suivante bien plus lente.
        allB_ = new QCheckBox(tr("Tous les fichiers ouverts"));
        allB_->setObjectName("hexSearchAllFiles");
        allB_->setToolTip(tr("Cherche le motif dans chaque fichier ouvert dans l'éditeur hexa, à toutes les adresses"));
        similar_ = new QSpinBox;
        similar_->setObjectName("hexSearchSimilarity");
        similar_->setRange(50, 100);
        similar_->setValue(100);
        similar_->setSuffix(tr(" %"));
        similar_->setToolTip(tr("Part des octets du motif qui doivent être présents (les jokers ne comptent pas). En dessous de 100 %, "
                                "« Tout trouver » liste aussi les suites qui ressemblent au motif, des plus proches aux plus lointaines."));
        auto* similarLabel = new QLabel(tr("Similitude :"));
        similarLabel->setBuddy(similar_);
        // Le champ de saisie interne du compteur n'hérite pas du nom donné par l'étiquette.
        if (auto* field = similar_->findChild<QLineEdit*>()) field->setAccessibleName(similarLabel->text());
        optRow->addWidget(allB_);
        optRow->addWidget(similarLabel);
        optRow->addWidget(similar_);
        optRow->addStretch(1);
        auto* prevB = new QPushButton(tr("◀ Précédent"));
        auto* nextB = new QPushButton(tr("Suivant ▶"));
        auto* allB = new QPushButton(icon("search"), tr("Tout trouver"));
        allB->setObjectName("hexFindAll");
        nextB->setToolTip(tr("F3 dans l'éditeur ; Maj+F3 : précédent"));
        optRow->addWidget(prevB);
        optRow->addWidget(nextB);
        optRow->addWidget(allB);
        grid->addRow(QString(), optRow);
        lay->addWidget(top);
        info_ = new QLabel;
        info_->setContentsMargins(8, 3, 8, 3);
        info_->setObjectName("Dim");
        cancelB_ = new QPushButton(tr("Annuler"));
        cancelB_->hide();
        auto* infoRow = new QHBoxLayout;
        infoRow->addWidget(info_, 1);
        infoRow->addWidget(cancelB_);
        lay->addLayout(infoRow);
        results_ = new QTreeWidget;
        results_->setAccessibleName(tr("Résultats de la recherche"));
        results_->setHeaderLabels({tr("Position"), tr("Octets"), tr("Score")});
        results_->setRootIsDecorated(false);
        results_->setUniformRowHeights(true);
        results_->header()->resizeSection(0, 220);
        lay->addWidget(results_, 1);

        connect(query_, &QLineEdit::returnPressed, this, [this] { find(false); });
        auto saveSearch = [this] {
            QSettings s;
            s.setValue("hex/search/query", query_->text());
            s.setValue("hex/search/replacement", replace_->text());
            s.setValue("hex/search/kind", kind_->currentIndex());
            s.setValue("hex/search/caseSensitive", caseB_->isChecked());
            s.setValue("hex/search/bigEndian", bigB_->isChecked());
            s.setValue("hex/search/selection", selB_->isChecked());
        };
        connect(query_, &QLineEdit::textChanged, this, saveSearch);
        connect(replace_, &QLineEdit::textChanged, this, saveSearch);
        connect(kind_, &QComboBox::currentIndexChanged, this, saveSearch);
        auto placeholder = [this] {
            query_->setPlaceholderText(commonKind() ? tr("Longueur minimale en octets (16 par défaut)") : tr("DE AD ?? EF, texte, nombre…"));
        };
        connect(kind_, &QComboBox::currentIndexChanged, this, placeholder);
        placeholder();
        connect(caseB_, &QCheckBox::toggled, this, saveSearch);
        connect(bigB_, &QCheckBox::toggled, this, saveSearch);
        connect(selB_, &QCheckBox::toggled, this, saveSearch);
        connect(nextB, &QPushButton::clicked, this, [this] { find(false); });
        connect(prevB, &QPushButton::clicked, this, [this] { find(true); });
        connect(allB, &QPushButton::clicked, this, &SearchTool::findAll);
        connect(replB, &QPushButton::clicked, this, &SearchTool::replaceOne);
        connect(replAllB, &QPushButton::clicked, this, &SearchTool::replaceAll);
        connect(cancelB_, &QPushButton::clicked, this, [this] {
            if (cancel_) *cancel_ = true;
        });
        connect(results_, &QTreeWidget::itemClicked, this, &SearchTool::showResult);
        connect(hub_, &HexHub::findRequested, this, [this](const QString& pattern) {
            if (!pattern.isEmpty()) {
                kind_->setCurrentIndex(0);
                query_->setText(pattern);
            }
            query_->setFocus();
            query_->selectAll();
        });
        connect(hub_, &HexHub::findNextRequested, this, [this](bool back) {
            if (!query_->text().isEmpty()) find(back);
            else emit hub_->workspace().toolRequested(QStringLiteral("hexsearch"));
        });
    }

private:
    // Rôles des lignes de résultats : adresse, document (nul : celui de la recherche), longueur, tous les fichiers.
    enum { OffsetRole = Qt::UserRole, DocumentRole, LengthRole, EveryFileRole };

    bool commonKind() const { return kind_->currentIndex() == kCommonKind; }
    // Recherche approchée ou dans plusieurs fichiers : ses résultats sont classés, pas parcourus depuis le curseur.
    bool ranked() const { return commonKind() || allB_->isChecked() || similar_->value() < 100; }

    void showResult(QTreeWidgetItem* it)
    {
        if (!it) return;
        const uint64_t a = it->data(0, OffsetRole).toULongLong();
        const uint64_t length = it->data(0, LengthRole).isValid() ? it->data(0, LengthRole).toULongLong() : hitLen_;
        auto select = [&](HexDocument* doc) {
            if (HexEditor* e = hub_->editorFor(doc)) e->selectRange(a, a + std::max<uint64_t>(1, length));
        };
        if (it->data(0, EveryFileRole).toBool()) {
            for (HexDocument* doc : hub_->files()) select(doc);
            return;
        }
        // Le document de la ligne peut avoir été fermé depuis la recherche.
        auto* listed = static_cast<HexDocument*>(it->data(0, DocumentRole).value<QObject*>());
        if (!listed) return select(searched_);
        if (!hub_->documents().contains(listed)) return;
        if (!hub_->active() || hub_->active()->document() != listed) hub_->showDocument(listed);
        select(listed);
    }

    // Résultat suivant ou précédent de la liste (elle est d'abord remplie s'il le faut).
    void stepResults(bool backward)
    {
        const int count = results_->topLevelItemCount();
        if (!count) return findAll();
        const int current = results_->indexOfTopLevelItem(results_->currentItem());
        const int next = current < 0 ? (backward ? count - 1 : 0) : (current + (backward ? count - 1 : 1)) % count;
        results_->setCurrentItem(results_->topLevelItem(next));
        showResult(results_->topLevelItem(next));
    }

    std::optional<Pattern> pattern(const QString& text, QString* error) const
    {
        if (commonKind()) {
            if (error) *error = tr("Les blocs communs se listent avec « Tout trouver » ; ils ne se remplacent pas.");
            return std::nullopt;
        }
        SearchQuery q;
        static const SearchKind kinds[] = {SearchKind::Hex, SearchKind::Text, SearchKind::TextUtf16, SearchKind::Integer, SearchKind::Integer,
                                           SearchKind::Integer, SearchKind::Integer, SearchKind::Float, SearchKind::Double};
        static const int sizes[] = {0, 0, 0, 1, 2, 4, 8, 0, 0};
        q.kind = kinds[kind_->currentIndex()];
        q.intSize = sizes[kind_->currentIndex()];
        q.text = text.toStdString();
        q.caseSensitive = caseB_->isChecked();
        q.bigEndian = bigB_->isChecked();
        std::string err;
        auto p = compilePattern(q, &err);
        if (!p && error) *error = QString::fromStdString(err);
        return p;
    }

    bool busy() const { return cancel_ != nullptr; }

    // Lance 'work' en arrière-plan (bouton Annuler), puis donne son résultat à 'done'. La source est un
    // instantané pour un gros fichier, qui peut être modifié ou fermé pendant ce temps.
    template <class Work, class Done> void inBackground(HexDocument* doc, const QString& message, Work work, Done done)
    {
        cancel_ = std::make_shared<std::atomic<bool>>(false);
        setBusy(true, message);
        std::shared_ptr<const ByteSource> src;
        if (doc->isMemory()) src = std::shared_ptr<const ByteSource>(std::shared_ptr<void>(), &doc->source());
        else src = doc->file()->snapshot();
        using Result = std::invoke_result_t<Work, const ByteSource&, const std::function<bool()>&>;
        auto* w = new QFutureWatcher<Result>(this);
        connect(w, &QFutureWatcher<Result>::finished, this,
                [this, w, done, cancel = cancel_, doc = QPointer<HexDocument>(doc), revision = doc->history().contentRevision()] {
                    w->deleteLater();
                    setBusy(false);
                    if (cancel->load()) return info_->setText(tr("Recherche arrêtée."));
                    if (!doc) return info_->clear();
                    if (!doc->isMemory() && revision != doc->history().contentRevision())
                        return info_->setText(tr("Le document a changé pendant la recherche : relancez-la."));
                    done(doc.data(), w->result());
                });
        w->setFuture(QtConcurrent::run([src, work, cancel = cancel_] { return work(*src, std::function<bool()>([cancel] { return cancel->load(); })); }));
    }

    static bool slow(HexDocument* doc) { return doc->isMemory() || doc->file()->streamed(); } // plusieurs Gio possibles

    void setBusy(bool on, const QString& message = {})
    {
        cancelB_->setVisible(on);
        if (!on) cancel_.reset();
        if (!message.isEmpty()) info_->setText(message);
    }

    void find(bool backward)
    {
        if (busy()) return;
        if (ranked()) return stepResults(backward);
        HexEditor* e = hub_->active();
        if (!e) return;
        QString err;
        auto p = pattern(query_->text(), &err);
        if (!p) return info_->setText(err);
        HexDocument* doc = e->document();
        const uint64_t from = backward ? e->selectionBegin() : (e->hasSelection() ? e->selectionBegin() + 1 : e->cursor() + 1);
        auto done = [this, len = p->bytes.size(), backward](HexDocument* doc, std::optional<uint64_t> at) {
            HexEditor* ed = hub_->editorFor(doc);
            if (!at) return info_->setText(backward ? tr("Aucune occurrence avant le curseur.") : tr("Aucune occurrence après le curseur."));
            if (ed) ed->selectRange(*at, *at + len);
            info_->setText(tr("Trouvé en %1.").arg(where(doc, *at)));
        };
        if (!slow(doc)) return done(doc, findNext(doc->source(), *p, from, backward));
        inBackground(doc, tr("Recherche…"), [pat = *p, from, backward](const ByteSource& src, const std::function<bool()>& cancel) {
            return findNext(src, pat, from, backward, cancel);
        }, done);
    }

    void findAll()
    {
        if (busy()) return;
        if (commonKind()) return findCommon();
        if (ranked()) return findSimilar();
        HexEditor* e = hub_->active();
        if (!e) return;
        QString err;
        auto p = pattern(query_->text(), &err);
        if (!p) return info_->setText(err);
        HexDocument* doc = e->document();
        uint64_t b = doc->source().base(), end = doc->source().end();
        if (selB_->isChecked()) {
            b = e->selectionBegin();
            end = e->selectionEnd();
        }
        searched_ = doc;
        hitLen_ = p->bytes.size();
        auto done = [this](HexDocument* doc, std::vector<uint64_t> hits) { showHits(doc, std::move(hits)); };
        if (!slow(doc)) return done(doc, hex::findAll(doc->source(), *p, b, end));
        inBackground(doc, doc->isMemory() ? tr("Recherche dans la mémoire…") : tr("Recherche…"),
                     [pat = *p, b, end](const ByteSource& src, const std::function<bool()>& cancel) { return hex::findAll(src, pat, b, end, kMaxHits, cancel); },
                     done);
    }

    // Instantané d'un document, lisible depuis un autre fil.
    static std::shared_ptr<const ByteSource> frozen(HexDocument* doc)
    {
        if (doc->isMemory()) return std::shared_ptr<const ByteSource>(std::shared_ptr<void>(), &doc->source());
        return doc->file()->snapshot();
    }

    struct Scope {
        QPointer<HexDocument> doc;
        std::shared_ptr<const ByteSource> source;
        uint64_t begin = 0, end = 0, revision = 0;
        bool changed() const { return !doc || (!doc->isMemory() && doc->history().contentRevision() != revision); }
    };

    // 'work(sources, cancel)' en arrière-plan sur des instantanés, puis 'done(résultat)' si rien n'a changé.
    template <class Work, class Done> void onSnapshots(const std::vector<Scope>& scopes, Work work, Done done)
    {
        cancel_ = std::make_shared<std::atomic<bool>>(false);
        setBusy(true, tr("Recherche…"));
        using Result = std::invoke_result_t<Work, const std::vector<Scope>&, const std::function<bool()>&>;
        auto* w = new QFutureWatcher<Result>(this);
        connect(w, &QFutureWatcher<Result>::finished, this, [this, w, done, scopes, cancel = cancel_] {
            w->deleteLater();
            setBusy(false);
            if (cancel->load()) return info_->setText(tr("Recherche arrêtée."));
            for (const auto& scope : scopes)
                if (scope.changed()) return info_->setText(tr("Le document a changé pendant la recherche : relancez-la."));
            done(w->result());
        });
        w->setFuture(QtConcurrent::run([scopes, work, cancel = cancel_] { return work(scopes, std::function<bool()>([cancel] { return cancel->load(); })); }));
    }

    void clearHits()
    {
        for (HexDocument* doc : hub_->documents())
            if (!doc->hits().empty()) doc->setHits({}, 0);
    }

    // Motif cherché avec un seuil de similitude, dans le document actif ou dans tous les fichiers ouverts.
    void findSimilar()
    {
        QString err;
        auto p = pattern(query_->text(), &err);
        if (!p) return info_->setText(err);
        HexEditor* e = hub_->active();
        std::vector<Scope> scopes;
        if (allB_->isChecked()) {
            for (HexDocument* doc : hub_->files()) scopes.push_back({doc, frozen(doc), 0, doc->source().size(), doc->history().contentRevision()});
        } else if (e) {
            HexDocument* doc = e->document();
            Scope scope{doc, frozen(doc), doc->source().base(), doc->source().end(), doc->history().contentRevision()};
            if (selB_->isChecked()) {
                scope.begin = e->selectionBegin();
                scope.end = e->selectionEnd();
            }
            scopes.push_back(scope);
        }
        if (scopes.empty()) return info_->setText(tr("Aucun fichier ouvert dans l'éditeur hexa."));
        searched_ = scopes.size() == 1 ? scopes[0].doc.data() : nullptr;
        hitLen_ = p->bytes.size();
        const int percent = similar_->value();
        onSnapshots(scopes, [pat = *p, percent](const std::vector<Scope>& all, const std::function<bool()>& cancel) {
            std::vector<report::SimilarResult> found;
            for (const auto& scope : all) found.push_back(report::findSimilar(*scope.source, pat, scope.begin, scope.end, percent, kMaxRanked, cancel));
            return found;
        }, [this, scopes](const std::vector<report::SimilarResult>& found) {
            // Tous fichiers confondus, par score décroissant ; à score égal, l'ordre des fichiers puis des adresses.
            struct Row {
                size_t scope;
                report::SimilarHit hit;
            };
            std::vector<Row> rows;
            uint64_t total = 0;
            size_t compared = 1;
            clearHits();
            for (size_t i = 0; i < found.size(); ++i) {
                total += found[i].total;
                compared = std::max<size_t>(1, found[i].compared);
                std::vector<uint64_t> offsets;
                for (const auto& hit : found[i].hits) {
                    rows.push_back({i, hit});
                    offsets.push_back(hit.offset);
                }
                std::sort(offsets.begin(), offsets.end());
                scopes[i].doc->setHits(std::move(offsets), hitLen_);
            }
            std::stable_sort(rows.begin(), rows.end(), [](const Row& x, const Row& y) { return x.hit.matching > y.hit.matching; });
            if (rows.size() > kMaxRanked) rows.resize(kMaxRanked);
            results_->clear();
            QList<QTreeWidgetItem*> items;
            for (const auto& row : rows) {
                HexDocument* doc = scopes[row.scope].doc;
                auto* it = new QTreeWidgetItem;
                it->setText(0, scopes.size() > 1 ? QStringLiteral("%1 · %2").arg(doc->name(), where(doc, row.hit.offset)) : where(doc, row.hit.offset));
                it->setData(0, OffsetRole, QVariant::fromValue<qulonglong>(row.hit.offset));
                it->setData(0, DocumentRole, QVariant::fromValue<QObject*>(doc));
                const auto bytes = doc->read(row.hit.offset, static_cast<size_t>(std::min<uint64_t>(std::max<uint64_t>(hitLen_, 8), 24)));
                it->setText(1, QString::fromStdString(formatBytes(bytes, CopyFormat::HexSpaced)));
                it->setFont(1, monospaceFont());
                it->setText(2, tr("%1 %").arg(row.hit.matching * 100 / compared));
                items << it;
            }
            results_->addTopLevelItems(items);
            info_->setText(tr("%n résultat(s) à %1 % ou plus.", nullptr, static_cast<int>(std::min<uint64_t>(total, INT_MAX))).arg(similar_->value()) +
                           (total > rows.size() ? tr(" Les %1 meilleurs sont listés.").arg(rows.size()) : QString()));
        });
    }

    // Suites d'octets identiques à la même adresse dans tous les fichiers ouverts.
    void findCommon()
    {
        const QString typed = query_->text().trimmed();
        bool ok = true;
        const qulonglong minimum = typed.isEmpty() ? 16 : typed.toULongLong(&ok);
        if (!ok || !minimum) return info_->setText(tr("Indiquez la longueur minimale des blocs, en octets."));
        std::vector<Scope> scopes;
        for (HexDocument* doc : hub_->files()) scopes.push_back({doc, frozen(doc), 0, doc->source().size(), doc->history().contentRevision()});
        if (scopes.size() < 2) return info_->setText(tr("Ouvrez au moins deux fichiers pour chercher leurs blocs communs."));
        searched_ = nullptr;
        struct Found {
            std::vector<report::Block> blocks;
            uint64_t total = 0;
        };
        onSnapshots(scopes, [minimum](const std::vector<Scope>& all, const std::function<bool()>& cancel) {
            std::vector<const ByteSource*> sources;
            for (const auto& scope : all) sources.push_back(scope.source.get());
            Found found;
            found.blocks = report::commonBlocks(sources, minimum, kMaxRanked, &found.total, cancel);
            return found;
        }, [this, scopes, minimum](const Found& found) {
            clearHits();
            results_->clear();
            QList<QTreeWidgetItem*> items;
            for (const auto& block : found.blocks) {
                auto* it = new QTreeWidgetItem;
                it->setText(0, QStringLiteral("%1 – %2").arg(hexNum(block.offset), hexNum(block.offset + block.length - 1)));
                it->setData(0, OffsetRole, QVariant::fromValue<qulonglong>(block.offset));
                it->setData(0, LengthRole, QVariant::fromValue<qulonglong>(block.length));
                it->setData(0, EveryFileRole, true);
                const auto bytes = scopes[0].doc->read(block.offset, static_cast<size_t>(std::min<uint64_t>(block.length, 24)));
                it->setText(1, QString::fromStdString(formatBytes(bytes, CopyFormat::HexSpaced)) + (block.length > 24 ? QStringLiteral(" …") : QString()));
                it->setFont(1, monospaceFont());
                it->setText(2, tr("%1 octets").arg(block.length));
                items << it;
            }
            results_->addTopLevelItems(items);
            info_->setText(tr("%n bloc(s) commun(s) d'au moins %1 octet(s) dans %2 fichiers.", nullptr, static_cast<int>(std::min<uint64_t>(found.total, INT_MAX)))
                               .arg(minimum)
                               .arg(scopes.size()) +
                           (found.total > found.blocks.size() ? tr(" Les %1 premiers sont listés.").arg(found.blocks.size()) : QString()));
        });
    }

    void showHits(HexDocument* doc, std::vector<uint64_t> hits)
    {
        results_->clear();
        const size_t shown = std::min<size_t>(hits.size(), 20000);
        QList<QTreeWidgetItem*> items;
        for (size_t i = 0; i < shown; ++i) {
            auto* it = new QTreeWidgetItem;
            it->setText(0, where(doc, hits[i]));
            it->setData(0, Qt::UserRole, QVariant::fromValue<qulonglong>(hits[i]));
            const auto bytes = doc->read(hits[i], static_cast<size_t>(std::min<uint64_t>(std::max<uint64_t>(hitLen_, 8), 24)));
            it->setText(1, QString::fromStdString(formatBytes(bytes, CopyFormat::HexSpaced)));
            it->setFont(1, monospaceFont());
            items << it;
        }
        results_->addTopLevelItems(items);
        info_->setText(hits.size() >= kMaxHits ? tr("100 000 occurrences ou plus (recherche arrêtée).")
                                             : tr("%n occurrence(s).", nullptr, static_cast<int>(hits.size())) +
                                                   (hits.size() > shown ? tr(" Les %1 premières sont listées.").arg(shown) : QString()));
        doc->setHits(std::move(hits), hitLen_);
    }

    std::optional<std::vector<uint8_t>> replacement(QString* err)
    {
        if (replace_->text().isEmpty() && kind_->currentIndex() >= 1 && kind_->currentIndex() <= 2) return std::vector<uint8_t>{};
        auto p = pattern(replace_->text(), err);
        if (!p) return std::nullopt;
        for (uint8_t m : p->mask)
            if (m != 0xFF) {
                *err = tr("Le remplacement ne peut pas contenir de joker.");
                return std::nullopt;
            }
        return p->bytes;
    }

    void replaceOne()
    {
        HexEditor* e = hub_->active();
        if (!e) return;
        QString err;
        auto p = pattern(query_->text(), &err);
        auto r = p ? replacement(&err) : std::nullopt;
        if (!p || !r) return info_->setText(err);
        HexDocument* doc = e->document();
        // La sélection doit être une occurrence ; sinon, chercher la suivante.
        const uint64_t b = e->selectionBegin();
        const auto cur = doc->read(b, p->bytes.size());
        if (!e->hasSelection() || e->selectionEnd() - b != p->bytes.size() || cur.size() != p->bytes.size() || !matchAt(*p, cur.data()))
            return find(false);
        if (!applyReplace(doc, b, p->bytes.size(), *r, &err)) return info_->setText(err);
        e->gotoOffset(b + r->size());
        find(false);
    }

    bool applyReplace(HexDocument* doc, uint64_t at, size_t oldLen, const std::vector<uint8_t>& with, QString* err)
    {
        if (with.size() == oldLen) return doc->overwrite(at, with, err);
        if (doc->isMemory()) {
            *err = tr("En mémoire, le remplacement doit avoir la même taille que la recherche.");
            return false;
        }
        doc->history().beginGroup();
        const bool ok = doc->erase(at, oldLen, err) && doc->insert(at, with, err);
        doc->history().endGroup();
        return ok;
    }

    void replaceAll()
    {
        HexEditor* e = hub_->active();
        if (!e) return;
        QString err;
        auto p = pattern(query_->text(), &err);
        auto r = p ? replacement(&err) : std::nullopt;
        if (!p || !r) return info_->setText(err);
        HexDocument* doc = e->document();
        uint64_t b = doc->source().base(), end = doc->source().end();
        if (selB_->isChecked()) {
            b = e->selectionBegin();
            end = e->selectionEnd();
        } else if (doc->isMemory())
            return info_->setText(tr("En mémoire, « Tout remplacer » agit seulement dans la sélection."));
        std::vector<uint64_t> hits;
        if (doc->isMemory() || !doc->file()->streamed()) hits = hex::findAll(doc->source(), *p, b, end, kMaxHits);
        else {
            const auto progress = modalProgress(this, tr("Recherche…"));
            bool stopped = false;
            uint64_t blocks = 0; // la recherche avance de 1 Mio entre deux appels
            hits = hex::findAll(doc->source(), *p, b, end, kMaxHits, [&] {
                return stopped = stopped || !progress(std::min(1.0, static_cast<double>(blocks++ << 20) / static_cast<double>(end - b)));
            });
            if (stopped) return info_->setText(tr("Recherche arrêtée."));
        }
        // Occurrences qui se chevauchent : seule la première est remplacée.
        std::vector<uint64_t> kept;
        for (uint64_t h : hits)
            if (kept.empty() || h >= kept.back() + p->bytes.size()) kept.push_back(h);
        if (kept.empty()) return info_->setText(tr("Aucune occurrence."));
        QString question = tr("Remplacer %n occurrence(s) ?", nullptr, static_cast<int>(kept.size()));
        if (hits.size() >= kMaxHits) question += QStringLiteral("\n") + tr("Le document en contient davantage : seules les premières seront remplacées.");
        if (QMessageBox::question(this, tr("Tout remplacer"), question) != QMessageBox::Yes)
            return;
        doc->history().beginGroup();
        bool ok = true;
        // De la fin vers le début : les tailles différentes ne décalent pas les suivantes.
        for (auto it = kept.rbegin(); it != kept.rend() && ok; ++it) ok = applyReplace(doc, *it, p->bytes.size(), *r, &err);
        doc->history().endGroup();
        info_->setText(ok ? tr("%n occurrence(s) remplacée(s) (Ctrl+Z pour annuler).", nullptr, static_cast<int>(kept.size())) : err);
        doc->setHits({}, 0);
    }

    static constexpr size_t kMaxHits = 100000;
    static constexpr size_t kMaxRanked = 4096; // résultats classés listés (similitude, blocs communs)
    static constexpr int kCommonKind = 9;      // dernier type de la liste : blocs communs
    HexHub* hub_;
    QLineEdit *query_, *replace_;
    QComboBox* kind_;
    QCheckBox *caseB_, *bigB_, *selB_, *allB_;
    QSpinBox* similar_;
    QLabel* info_;
    QPushButton* cancelB_;
    QTreeWidget* results_;
    std::shared_ptr<std::atomic<bool>> cancel_;
    QPointer<HexDocument> searched_;
    uint64_t hitLen_ = 0;
};

} // namespace

QWidget* createHexSearchTool(Workspace& ws) { return new SearchTool(ws); }

// ====================================================================== comparaison

namespace {

// Deux ou trois fichiers côte à côte, comparés à la même adresse.
class CompareTool : public QWidget {
public:
    explicit CompareTool(Workspace& ws) : ws_(ws), hub_(HexHub::of(ws))
    {
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);
        QHBoxLayout* bar = nullptr;
        lay->addWidget(stripWidget(bar));
        a_ = new QComboBox;
        b_ = new QComboBox;
        c_ = new QComboBox;
        c_->setObjectName("compareThird");
        c_->setToolTip(tr("Troisième fichier, facultatif : dans chaque vue, seuls les octets qui diffèrent des deux autres sont surlignés"));
        auto* prev = new QPushButton(tr("◀ Différence précédente"));
        auto* next = new QPushButton(tr("Différence suivante ▶"));
        const std::pair<QString, QComboBox*> choices[] = {{tr("A :"), a_}, {tr("B :"), b_}, {tr("C :"), c_}};
        for (const auto& [text, combo] : choices) {
            auto* label = new QLabel(text);
            label->setBuddy(combo);
            bar->addWidget(label);
            bar->addWidget(combo, 1);
        }
        prev->setObjectName("comparePrevious");
        next->setObjectName("compareNext");
        copy_ = new QToolButton;
        copy_->setObjectName("compareCopy");
        copy_->setIcon(icon("copy"));
        copy_->setText(tr("Recopier la sélection"));
        copy_->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        copy_->setToolTip(tr("Écrit les octets sélectionnés dans un autre des fichiers comparés, à la même adresse"));
        copy_->setPopupMode(QToolButton::InstantPopup);
        copy_->setMenu(new QMenu(copy_));
        copy_->setEnabled(false);
        patcher_ = new QPushButton(tr("Générer un patcher…"));
        patcher_->setToolTip(tr("Petit exécutable autonome qui transforme l'un des deux fichiers en l'autre"));
        patcher_->setEnabled(false);
        bar->addWidget(prev);
        bar->addWidget(next);
        bar->addWidget(copy_);
        bar->addWidget(patcher_);
        summary_ = new QLabel;
        summary_->setContentsMargins(8, 3, 8, 3);
        summary_->setObjectName("Dim");
        lay->addWidget(summary_);
        split_ = new QSplitter(Qt::Horizontal);
        lay->addWidget(split_, 1);
        hint_ = new QLabel(tr("Ouvrez deux fichiers (ou deux copies de la mémoire : « Ouvrir la sélection comme document ») pour les comparer octet par octet."));
        hint_->setWordWrap(true);
        hint_->setAlignment(Qt::AlignCenter);
        hint_->setObjectName("Dim");
        lay->addWidget(hint_, 1);
        connect(hub_, &HexHub::documentsChanged, this, &CompareTool::fillCombos);
        for (QComboBox* combo : {a_, b_, c_}) connect(combo, &QComboBox::currentIndexChanged, this, &CompareTool::rebuild);
        connect(next, &QPushButton::clicked, this, [this] { jump(false); });
        connect(prev, &QPushButton::clicked, this, [this] { jump(true); });
        connect(copy_->menu(), &QMenu::aboutToShow, this, &CompareTool::fillCopyMenu);
        connect(patcher_, &QPushButton::clicked, this, [this] {
            if (docA() && docB() && docA() != docB()) PatcherDialog(docA(), docB(), this).exec();
        });
        delay_.setSingleShot(true);
        connect(&delay_, &QTimer::timeout, this, &CompareTool::compareInBackground);
        fillCombos();
    }
    ~CompareTool() override { stopComparing(); }

private:
    static HexDocument* chosen(const QComboBox* c) { return static_cast<HexDocument*>(c->currentData().value<QObject*>()); }

    void fillCombos()
    {
        const auto docs = hub_->files();
        auto fill = [&](QComboBox* c, int fallback, bool optional) {
            QPointer<HexDocument> cur = chosen(c);
            QSignalBlocker blk(c);
            c->clear();
            if (optional) c->addItem(tr("(aucun)"), QVariant::fromValue<QObject*>(nullptr));
            for (auto* d : docs) c->addItem(d->title(), QVariant::fromValue<QObject*>(d));
            int i = cur ? c->findData(QVariant::fromValue<QObject*>(cur.data())) : -1;
            c->setCurrentIndex(i >= 0 ? i : std::min(fallback, c->count() - 1));
        };
        fill(a_, 0, false);
        fill(b_, 1, false);
        fill(c_, 0, true);
        // Un seul document au départ : B avait pris le même que A ; le second ouvert le remplace.
        if (b_->count() > 1 && b_->currentIndex() == a_->currentIndex()) {
            QSignalBlocker blk(b_);
            b_->setCurrentIndex(a_->currentIndex() == 0 ? 1 : 0);
        }
        rebuild();
    }

    HexDocument* docA() const { return chosen(a_); }
    HexDocument* docB() const { return chosen(b_); }
    // Documents comparés : A et B, puis C s'il est choisi et distinct ; vide tant qu'il n'y en a pas deux.
    QList<HexDocument*> compared() const
    {
        HexDocument *a = docA(), *b = docB(), *c = chosen(c_);
        if (!a || !b || a == b) return {};
        QList<HexDocument*> docs{a, b};
        if (c && c != a && c != b) docs << c;
        return docs;
    }

    void rebuild()
    {
        const auto docs = compared();
        const bool ok = !docs.isEmpty();
        hint_->setVisible(!ok);
        split_->setVisible(ok);
        copy_->setEnabled(ok);
        QList<HexDocument*> shown;
        for (const auto& pane : panes_)
            if (pane) shown << pane->document();
        if (ok && shown == docs) return computeDiffs();
        for (const auto& pane : panes_) delete pane;
        panes_.clear();
        if (!ok) {
            stopComparing();
            diffs_.clear();
            patcher_->setEnabled(false);
            summary_->clear();
            return;
        }
        for (HexDocument* d : docs) {
            auto* pane = new EditorPane(ws_, d, false);
            split_->addWidget(pane);
            panes_ << pane;
            connect(d, &HexDocument::changed, this, &CompareTool::computeDiffs, Qt::UniqueConnection);
        }
        for (int i = 0; i < panes_.size(); ++i) {
            HexEditor* e = panes_[i]->editor();
            HexEditor* others[2] = {};
            int n = 0;
            for (int j = 0; j < panes_.size(); ++j)
                if (j != i) others[n++] = panes_[j]->editor();
            e->setCompareWith(others[0], others[1]);
            // Défilement synchronisé.
            for (HexEditor* o : others)
                if (o)
                    connect(e, &HexEditor::topChanged, o, [o](uint64_t t) {
                        if (o->topOffset() != t) o->setTopOffset(t);
                    });
        }
        computeDiffs();
    }

    struct Differences {
        std::vector<std::pair<uint64_t, uint64_t>> ranges;
        uint64_t bytes = 0;
        std::vector<uint64_t> sizes;
        uint64_t equal[3] = {}; // octets identiques à la même adresse : A/B, A/C, B/C
        bool unreadable = false;
    };

    static Differences compare(const std::vector<const ByteSource*>& sources, const std::function<bool()>& cancel)
    {
        Differences d;
        for (const auto* s : sources) d.sizes.push_back(s->size());
        std::vector<uint64_t> sorted = d.sizes;
        std::sort(sorted.begin(), sorted.end());
        const uint64_t common = sorted.front(), longest = sorted.back();
        // Au-delà du plus court, seules deux sources de trois se comparent encore (taux de similitude).
        const uint64_t paired = sources.size() == 3 ? sorted[1] : common;
        constexpr size_t kChunk = 1 << 20, kBlock = 4096;
        static constexpr int kPairs[3][2] = {{0, 1}, {0, 2}, {1, 2}};
        std::vector<std::vector<uint8_t>> bufs(sources.size(), std::vector<uint8_t>(kChunk));
        std::vector<size_t> got(sources.size());
        for (uint64_t at = 0; at < paired; at += kChunk) {
            if (cancel && cancel()) return d;
            for (size_t s = 0; s < sources.size(); ++s) {
                got[s] = d.sizes[s] > at ? static_cast<size_t>(std::min<uint64_t>(kChunk, d.sizes[s] - at)) : 0;
                if (got[s] && sources[s]->read(at, bufs[s].data(), got[s]) != got[s]) d.unreadable = true;
            }
            if (sources.size() == 3)
                for (int p = 0; p < 3; ++p) {
                    const uint8_t *x = bufs[kPairs[p][0]].data(), *y = bufs[kPairs[p][1]].data();
                    const size_t n = std::min(got[kPairs[p][0]], got[kPairs[p][1]]);
                    if (n && !std::memcmp(x, y, n)) d.equal[p] += n;
                    else
                        for (size_t i = 0; i < n; ++i) d.equal[p] += x[i] == y[i];
                }
            if (at >= common) continue;
            const size_t n = static_cast<size_t>(std::min<uint64_t>(kChunk, common - at));
            for (size_t o = 0; o < n; o += kBlock) {
                const size_t e = std::min(n, o + kBlock);
                bool same = true;
                for (size_t s = 1; s < sources.size() && same; ++s) same = !std::memcmp(bufs[0].data() + o, bufs[s].data() + o, e - o);
                if (same) continue;
                for (size_t i = o; i < e; ++i) {
                    bool differs = false;
                    for (size_t s = 1; s < sources.size() && !differs; ++s) differs = bufs[s][i] != bufs[0][i];
                    if (!differs) continue;
                    ++d.bytes;
                    if (!d.ranges.empty() && d.ranges.back().second == at + i) ++d.ranges.back().second;
                    else if (d.ranges.size() < 100000) d.ranges.push_back({at + i, at + i + 1});
                }
            }
        }
        if (sources.size() == 2) d.equal[0] = common - d.bytes;
        if (common != longest) d.ranges.push_back({common, longest});
        return d;
    }

    void stopComparing()
    {
        delay_.stop();
        if (cancel_) *cancel_ = true;
        cancel_.reset();
    }

    void computeDiffs()
    {
        stopComparing();
        diffs_.clear();
        patcher_->setEnabled(false);
        const auto docs = compared();
        if (docs.isEmpty()) return;
        bool streamed = false;
        std::vector<const ByteSource*> sources;
        for (HexDocument* d : docs) {
            streamed = streamed || d->file()->streamed();
            sources.push_back(&d->source());
        }
        if (!streamed) return showDiffs(compare(sources, {}));
        // Gros fichiers : en arrière-plan, quand l'outil est visible et que la saisie marque une pause.
        summary_->setText(tr("Comparaison…"));
        if (isVisible()) delay_.start(300);
        else stale_ = true;
    }

    void compareInBackground()
    {
        const auto docs = compared();
        if (docs.isEmpty()) return;
        cancel_ = std::make_shared<std::atomic<bool>>(false);
        auto* w = new QFutureWatcher<Differences>(this);
        connect(w, &QFutureWatcher<Differences>::finished, this, [this, w, cancel = cancel_] {
            w->deleteLater();
            if (cancel->load()) return; // remplacée par une autre
            cancel_.reset();
            showDiffs(w->result());
        });
        std::vector<std::shared_ptr<const ByteSource>> snapshots;
        for (HexDocument* d : docs) snapshots.push_back(d->file()->snapshot());
        w->setFuture(QtConcurrent::run([snapshots, cancel = cancel_] {
            std::vector<const ByteSource*> sources;
            for (const auto& s : snapshots) sources.push_back(s.get());
            return compare(sources, [cancel] { return cancel->load(); });
        }));
    }

    void showEvent(QShowEvent* e) override
    {
        QWidget::showEvent(e);
        if (stale_) computeDiffs();
        stale_ = false;
    }

    void hideEvent(QHideEvent* e) override
    {
        QWidget::hideEvent(e);
        if (delay_.isActive() || cancel_) stale_ = true;
        stopComparing();
    }

    void showDiffs(Differences d)
    {
        diffs_ = std::move(d.ranges);
        patcher_->setEnabled(!diffs_.empty() && !d.unreadable);
        if (d.unreadable) return summary_->setText(tr("Un des fichiers n'est plus lisible en entier (modifié par un autre programme ?)."));
        const bool sameSizes = std::all_of(d.sizes.begin(), d.sizes.end(), [&](uint64_t s) { return s == d.sizes[0]; });
        QStringList sizes;
        for (uint64_t s : d.sizes) sizes << QString::number(s);
        QString text = diffs_.empty() ? tr("Contenus identiques (%1 octets).").arg(d.sizes[0])
                                      : tr("%1 plage(s) différente(s), %2 octet(s) différent(s)%3.")
                                            .arg(diffs_.size())
                                            .arg(d.bytes)
                                            .arg(sameSizes ? QString() : tr(" ; tailles différentes : %1 octets").arg(sizes.join(tr(" et "))));
        if (!diffs_.empty()) {
            // Octets identiques à la même adresse, rapportés au plus grand fichier de chaque paire.
            static constexpr int kPairs[3][2] = {{0, 1}, {0, 2}, {1, 2}};
            QStringList rates;
            for (int p = 0; p < (d.sizes.size() == 3 ? 3 : 1); ++p) {
                const uint64_t largest = std::max(d.sizes[kPairs[p][0]], d.sizes[kPairs[p][1]]);
                const double rate = largest ? static_cast<double>(d.equal[p]) * 100.0 / static_cast<double>(largest) : 100.0;
                // Arrondi vers le bas : 100 % seulement quand tout est identique.
                rates << QStringLiteral("%1/%2 %3 %")
                             .arg(QChar(QLatin1Char("ABC"[kPairs[p][0]])))
                             .arg(QChar(QLatin1Char("ABC"[kPairs[p][1]])))
                             .arg(QLocale().toString(std::floor(rate * 10.0) / 10.0, 'f', 1));
            }
            text += QStringLiteral("   ·   ") + tr("Similitude : %1").arg(rates.join(QStringLiteral("   ")));
        }
        summary_->setText(text);
    }

    void jump(bool backward)
    {
        if (panes_.isEmpty() || !panes_[0] || diffs_.empty()) return;
        HexEditor* ea = panes_[0]->editor();
        const uint64_t cur = ea->cursor();
        // En arrière, partir du début de la sélection : après un saut, le curseur est sur le dernier octet
        // de la plage, et la recherche retomberait sur cette même plage.
        const uint64_t from = ea->selectionBegin();
        const std::pair<uint64_t, uint64_t>* target = nullptr;
        if (!backward) {
            for (const auto& d : diffs_)
                if (d.first > cur) {
                    target = &d;
                    break;
                }
        } else {
            for (auto it = diffs_.rbegin(); it != diffs_.rend(); ++it)
                if (it->second <= from) {
                    target = &*it;
                    break;
                }
        }
        if (!target) return;
        for (const auto& pane : panes_)
            if (pane) pane->editor()->selectRange(target->first, target->second);
    }

    // Vue d'où part la copie : celle qui a reçu le focus en dernier, sinon A.
    EditorPane* sourcePane() const
    {
        for (const auto& pane : panes_)
            if (pane && pane->editor() == hub_->active()) return pane;
        return panes_.isEmpty() ? nullptr : panes_[0].data();
    }

    void fillCopyMenu()
    {
        QMenu* menu = copy_->menu();
        menu->clear();
        EditorPane* from = sourcePane();
        if (!from) return;
        const uint64_t begin = from->editor()->selectionBegin(), end = from->editor()->selectionEnd();
        menu->addSection(tr("%1 : %2 octet(s) à partir de %3").arg(from->document()->name()).arg(end - begin).arg(hexNum(begin)));
        for (const auto& pane : panes_)
            if (pane && pane != from)
                menu->addAction(tr("Vers %1").arg(pane->document()->name()), this,
                                [this, source = QPointer<EditorPane>(from), target = pane] { copySelection(source, target); });
    }

    void copySelection(EditorPane* from, EditorPane* to)
    {
        if (!from || !to) return;
        const uint64_t begin = from->editor()->selectionBegin();
        const auto bytes = from->editor()->selectedBytes();
        if (bytes.empty()) return;
        HexDocument* target = to->document();
        // Rien n'est écrit si la plage ne tient pas en entier dans le fichier d'arrivée.
        if (begin + bytes.size() > target->source().size()) {
            QMessageBox::warning(this, tr("Recopier la sélection"), tr("La plage dépasse la fin de « %1 » : rien n'a été copié.").arg(target->name()));
            return;
        }
        QString error;
        if (!target->overwrite(begin, bytes, &error)) {
            QMessageBox::warning(this, tr("Recopier la sélection"), error);
            return;
        }
        to->editor()->selectRange(begin, begin + bytes.size());
    }

    Workspace& ws_;
    HexHub* hub_;
    QComboBox *a_, *b_, *c_;
    QLabel *summary_, *hint_;
    QPushButton* patcher_;
    QToolButton* copy_;
    QSplitter* split_;
    QList<QPointer<EditorPane>> panes_;
    std::vector<std::pair<uint64_t, uint64_t>> diffs_;
    QTimer delay_;
    std::shared_ptr<std::atomic<bool>> cancel_; // comparaison en cours
    bool stale_ = false;                        // à refaire quand l'outil sera affiché
};

} // namespace

QWidget* createHexCompareTool(Workspace& ws) { return new CompareTool(ws); }
