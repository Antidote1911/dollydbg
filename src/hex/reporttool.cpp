// Outil « Reporter des changements » : A est un original, B le même fichier modifié, C un troisième fichier à
// adapter. L'outil liste les changements de A vers B, cherche pour chacun où il s'applique dans C (les adresses
// peuvent différer : les octets voisins servent de repère) et le reporte dans C à la demande, un par un.
#include "hexeditor.h"
#include "hexreport.hpp"
#include "hextools.h"
#include "icons.h"
#include "style.h"
#include "workspace.h"

#include <QAbstractTableModel>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QSplitter>
#include <QTableView>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QtConcurrent>

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_set>
#include <vector>

using namespace hex;
using namespace hex::report;

namespace {

using Bytes = std::shared_ptr<const std::vector<uint8_t>>;
using Changes = std::shared_ptr<const std::vector<Change>>;

QString hexAddress(uint64_t v) { return QStringLiteral("0x%1").arg(v, 8, 16, QLatin1Char('0')).toUpper().replace(QLatin1String("0X"), QLatin1String("0x")); }

// Premiers octets d'une plage ; « ∅ » pour une plage vide (insertion ou suppression).
QString preview(const std::vector<uint8_t>& data, Span span, size_t limit)
{
    if (span.empty() || span.end > data.size()) return QStringLiteral("∅");
    const size_t n = std::min(limit, span.size());
    QString text = QString::fromStdString(formatBytes({data.begin() + static_cast<std::ptrdiff_t>(span.begin), data.begin() + static_cast<std::ptrdiff_t>(span.begin + n)},
                                                      CopyFormat::HexSpaced));
    if (span.size() > limit) text += QStringLiteral(" …");
    return text;
}

const QColor kConflict(0xe0, 0x5a, 0x50), kCaution(0xd9, 0xa4, 0x41);

struct Verdict {
    QString text;
    QColor color; // invalide : couleur ordinaire
};

Verdict verdictOf(const Candidate& c)
{
    switch (c.state) {
    case State::Applied: return {QObject::tr("Déjà modifié"), {}};
    case State::Conflict: return {QObject::tr("Valeur différente"), kConflict};
    case State::Original: break;
    }
    return c.weak() ? Verdict{QObject::tr("À vérifier"), kCaution} : Verdict{QObject::tr("Conforme à A"), {}};
}

// Recherche des emplacements en arrière-plan : le changement regardé passe avant les autres.
struct Job {
    std::atomic<bool> cancel{false};
    std::atomic<size_t> priority{0};
    std::mutex mutex;
    std::vector<std::pair<size_t, std::vector<Candidate>>> found; // résultats pas encore repris par l'outil
};

void locateAll(const std::shared_ptr<Job>& job, const Bytes& a, const Bytes& b, const Bytes& c, const Changes& changes, size_t radius)
{
    std::vector<bool> done(changes->size(), false);
    size_t next = 0, count = 0;
    while (count < changes->size() && !job->cancel.load()) {
        size_t index = job->priority.load();
        if (index >= done.size() || done[index]) {
            while (done[next]) ++next;
            index = next;
        }
        auto candidates = Locator(*a, *b, (*changes)[index], radius).locate(*c, job->cancel);
        if (job->cancel.load()) break;
        done[index] = true;
        ++count;
        const std::lock_guard lock(job->mutex);
        job->found.emplace_back(index, std::move(candidates));
    }
}

// Ce que l'outil sait à un instant donné ; le modèle de la liste le lit.
struct ReportState {
    Bytes data[3];
    Changes changes = std::make_shared<std::vector<Change>>();
    std::vector<std::optional<std::vector<Candidate>>> matches;
    bool truncated = false;
};

class ChangesModel : public QAbstractTableModel {
public:
    enum { Number, Address, Before, After, Target, Score, Status, Columns };
    ChangesModel(const ReportState& state, QObject* parent) : QAbstractTableModel(parent), state_(state) {}
    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : static_cast<int>(state_.changes->size()); }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : Columns; }

    QVariant headerData(int section, Qt::Orientation orientation, int role) const override
    {
        if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
        switch (section) {
        case Number: return tr("N°");
        case Address: return tr("Adresse dans A");
        case Before: return tr("Avant (A)");
        case After: return tr("Après (B)");
        case Target: return tr("Position dans C");
        case Score: return tr("Score");
        case Status: return tr("État");
        }
        return {};
    }

    QVariant data(const QModelIndex& index, int role) const override
    {
        const size_t row = static_cast<size_t>(index.row());
        if (!index.isValid() || row >= state_.changes->size() || !state_.data[0] || !state_.data[1]) return {};
        const Change& change = (*state_.changes)[row];
        const auto* found = row < state_.matches.size() && state_.matches[row] ? &*state_.matches[row] : nullptr;
        const Candidate* best = found && !found->empty() ? &found->front() : nullptr;
        if (role == Qt::ForegroundRole && index.column() == Status && found) {
            if (!best) return kConflict;
            if (ambiguous(*found)) return kCaution;
            const QColor color = verdictOf(*best).color;
            return color.isValid() ? QVariant(color) : QVariant();
        }
        if (role == Qt::FontRole && index.column() != Status && index.column() != Number) return monospaceFont();
        if (role == Qt::TextAlignmentRole && (index.column() == Number || index.column() == Score)) return int(Qt::AlignRight | Qt::AlignVCenter);
        if (role != Qt::DisplayRole) return {};
        switch (index.column()) {
        case Number: return index.row() + 1;
        case Address: return hexAddress(change.before.begin);
        case Before: return preview(*state_.data[0], change.before, 6);
        case After: return preview(*state_.data[1], change.after, 6);
        case Target: return best ? hexAddress(best->pos) : QStringLiteral("—");
        case Score: return best ? tr("%1 %").arg(best->score) : QString();
        case Status:
            if (!state_.data[2]) return QString();
            if (!found) return tr("En attente");
            if (!best) return tr("Non localisé");
            return ambiguous(*found) ? tr("Ambigu") : verdictOf(*best).text;
        }
        return {};
    }

    void reset(const std::function<void()>& change)
    {
        beginResetModel();
        change();
        endResetModel();
    }
    void rowsUpdated(int first, int last) { emit dataChanged(index(first, Target), index(last, Status)); }

private:
    const ReportState& state_;
};

class ReportTool : public QWidget {
public:
    explicit ReportTool(Workspace& ws) : ws_(ws), hub_(HexHub::of(ws))
    {
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);

        auto strip = [&](QHBoxLayout*& row) {
            auto* w = new QWidget;
            w->setObjectName("ToolBarStrip");
            w->setAttribute(Qt::WA_StyledBackground);
            row = new QHBoxLayout(w);
            row->setContentsMargins(6, 4, 6, 4);
            row->setSpacing(4);
            lay->addWidget(w);
        };
        QHBoxLayout* files = nullptr;
        strip(files);
        const struct {
            QString label, tip;
            const char* name;
        } roles[3] = {{tr("A · original :"), tr("Le fichier avant modification (lecture seule ici)"), "reportA"},
                      {tr("B · modifié :"), tr("Le même fichier après modification (lecture seule ici)"), "reportB"},
                      {tr("C · cible :"), tr("Le fichier à adapter : les changements choisis y sont reportés"), "reportC"}};
        for (int i = 0; i < 3; ++i) {
            combo_[i] = new QComboBox;
            combo_[i]->setObjectName(roles[i].name);
            combo_[i]->setToolTip(roles[i].tip);
            auto* label = new QLabel(roles[i].label);
            label->setBuddy(combo_[i]);
            files->addWidget(label);
            files->addWidget(combo_[i], 1);
            if (i == 1) {
                auto* swap = new QPushButton(tr("Inverser A / B"));
                swap->setToolTip(tr("Permuter les deux références"));
                files->addWidget(swap);
                connect(swap, &QPushButton::clicked, this, &ReportTool::swapReferences);
            }
        }
        auto* example = new QPushButton(tr("Exemple"));
        example->setObjectName("reportExample");
        example->setToolTip(tr("Ouvre trois petits fichiers en mémoire pour essayer : cinq changements, dont un déjà présent dans C, "
                               "un sur une valeur différente et un à deux emplacements possibles"));
        files->addWidget(example);
        connect(example, &QPushButton::clicked, this, &ReportTool::openExample);

        QHBoxLayout* actions = nullptr;
        strip(actions);
        auto* previous = new QPushButton(tr("◀ Changement précédent"));
        auto* next = new QPushButton(tr("Changement suivant ▶"));
        previous->setObjectName("reportPrevious");
        next->setObjectName("reportNext");
        radius_ = new QSpinBox;
        radius_->setObjectName("reportRadius");
        radius_->setRange(4, 128);
        radius_->setValue(16);
        radius_->setSuffix(tr(" octets"));
        radius_->setToolTip(tr("Nombre d'octets voisins examinés de chaque côté du changement. Augmentez-le pour départager des suites "
                               "répétées ; réduisez-le si les alentours du changement sont très différents dans C."));
        auto* radiusLabel = new QLabel(tr("Contexte ± :"));
        radiusLabel->setBuddy(radius_);
        if (auto* field = radius_->findChild<QLineEdit*>()) field->setAccessibleName(radiusLabel->text());
        stop_ = new QPushButton(tr("Arrêter"));
        stop_->setToolTip(tr("Analyse des positions dans C"));
        manualB_ = new QPushButton(tr("Utiliser le curseur de C"));
        manualB_->setObjectName("reportManual");
        manualB_->setToolTip(tr("Reporter le changement à l'adresse du curseur de la vue C plutôt qu'à un emplacement proposé"));
        apply_ = new QPushButton(icon("patch"), tr("Appliquer à C"));
        apply_->setObjectName("reportApply");
        apply_->setToolTip(tr("Reporte ce changement dans C, à l'emplacement choisi. Le fichier sur le disque ne change qu'à l'enregistrement."));
        actions->addWidget(previous);
        actions->addWidget(next);
        actions->addSpacing(8);
        actions->addWidget(radiusLabel);
        actions->addWidget(radius_);
        actions->addWidget(stop_);
        actions->addStretch(1);
        actions->addWidget(manualB_);
        actions->addWidget(apply_);

        summary_ = new QLabel;
        summary_->setObjectName("Dim");
        summary_->setContentsMargins(8, 3, 8, 3);
        lay->addWidget(summary_);

        hint_ = new QLabel(tr("Ouvrez trois fichiers dans l'éditeur hexa : un original (A), sa version modifiée (B) et le fichier à adapter (C). "
                              "L'outil liste les changements de A vers B et cherche où les reporter dans C, même si les adresses diffèrent. "
                              "Le bouton « Exemple » ouvre trois fichiers pour essayer."));
        hint_->setWordWrap(true);
        hint_->setAlignment(Qt::AlignCenter);
        hint_->setObjectName("Dim");
        lay->addWidget(hint_, 1);

        body_ = new QSplitter(Qt::Vertical);
        lay->addWidget(body_, 1);
        auto* lists = new QSplitter(Qt::Horizontal);
        model_ = new ChangesModel(state_, this);
        table_ = new QTableView;
        table_->setObjectName("reportChanges");
        table_->setAccessibleName(tr("Changements de A vers B"));
        table_->setModel(model_);
        table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        table_->setSelectionMode(QAbstractItemView::SingleSelection);
        table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table_->setShowGrid(false);
        table_->setWordWrap(false);
        table_->verticalHeader()->hide();
        table_->verticalHeader()->setDefaultSectionSize(fontMetrics().height() + 6);
        table_->horizontalHeader()->setStretchLastSection(true);
        static const int widths[] = {48, 124, 150, 150, 124, 60};
        for (int i = 0; i < 6; ++i) table_->setColumnWidth(i, widths[i]);
        lists->addWidget(table_);
        auto* right = new QWidget;
        auto* rightLay = new QVBoxLayout(right);
        rightLay->setContentsMargins(0, 0, 0, 0);
        rightLay->setSpacing(0);
        candidates_ = new QTreeWidget;
        candidates_->setObjectName("reportCandidates");
        candidates_->setAccessibleName(tr("Emplacements proposés dans C"));
        candidates_->setHeaderLabels({tr("Position dans C"), tr("Score"), tr("Voisins"), tr("État"), tr("Décalage")});
        candidates_->setRootIsDecorated(false);
        candidates_->setUniformRowHeights(true);
        candidates_->header()->resizeSection(0, 124);
        candidates_->header()->resizeSection(1, 60);
        candidates_->header()->resizeSection(2, 70);
        candidates_->header()->resizeSection(3, 130);
        rightLay->addWidget(candidates_, 1);
        detail_ = new QLabel;
        detail_->setObjectName("reportDetail");
        detail_->setContentsMargins(8, 4, 8, 4);
        detail_->setWordWrap(true);
        detail_->setTextInteractionFlags(Qt::TextSelectableByMouse);
        rightLay->addWidget(detail_);
        lists->addWidget(right);
        lists->setStretchFactor(0, 3);
        lists->setStretchFactor(1, 2);
        body_->addWidget(lists);
        panes_ = new QSplitter(Qt::Horizontal);
        body_->addWidget(panes_);
        body_->setStretchFactor(0, 2);
        body_->setStretchFactor(1, 3);

        refresh_.setSingleShot(true);
        refresh_.setInterval(250);
        connect(&refresh_, &QTimer::timeout, this, &ReportTool::reload);
        poll_.setInterval(60);
        connect(&poll_, &QTimer::timeout, this, &ReportTool::collect);
        connect(hub_, &HexHub::documentsChanged, this, &ReportTool::fillCombos);
        for (auto* combo : combo_) connect(combo, &QComboBox::currentIndexChanged, this, &ReportTool::rebuild);
        connect(next, &QPushButton::clicked, this, [this] { step(true); });
        connect(previous, &QPushButton::clicked, this, [this] { step(false); });
        connect(radius_, &QSpinBox::valueChanged, this, [this] {
            reveal_ = true;
            locate();
        });
        connect(stop_, &QPushButton::clicked, this, [this] {
            if (job_) {
                stopJob();
                paused_ = true;
                refreshView();
            } else {
                reveal_ = true;
                locate();
            }
        });
        connect(manualB_, &QPushButton::clicked, this, &ReportTool::chooseCursor);
        connect(apply_, &QPushButton::clicked, this, &ReportTool::requestApply);
        connect(table_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this](const QModelIndex& current) {
            if (current.isValid() && !updating_) selectChange(current.row());
        });
        connect(candidates_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item) {
            const int row = candidates_->indexOfTopLevelItem(item);
            if (row < 0 || item->data(0, Qt::UserRole).toBool()) return; // la ligne « Manuel » est déjà choisie
            choice_ = row;
            manual_.reset();
            reveal_ = true;
            refreshView();
        });
        fillCombos();
    }
    ~ReportTool() override { stopJob(); }

private:
    static HexDocument* chosen(const QComboBox* c) { return static_cast<HexDocument*>(c->currentData().value<QObject*>()); }

    void fillCombos()
    {
        const auto docs = hub_->files();
        for (int i = 0; i < 3; ++i) {
            QComboBox* c = combo_[i];
            QPointer<HexDocument> current = chosen(c);
            const bool none = c->count() && !current; // « (aucun) » choisi pour C
            QSignalBlocker block(c);
            c->clear();
            if (i == 2) c->addItem(tr("(aucun)"), QVariant::fromValue<QObject*>(nullptr));
            for (auto* d : docs) c->addItem(d->title(), QVariant::fromValue<QObject*>(d));
            int index = current ? c->findData(QVariant::fromValue<QObject*>(current.data())) : -1;
            // Par défaut les trois premiers fichiers ouverts, dans l'ordre.
            if (index < 0) index = i == 2 ? (none || docs.size() < 3 ? 0 : 3) : std::min(i, static_cast<int>(c->count()) - 1);
            c->setCurrentIndex(index);
        }
        // Un seul document au départ : B avait pris le même que A ; le second ouvert le remplace.
        if (combo_[1]->count() > 1 && combo_[1]->currentIndex() == combo_[0]->currentIndex()) {
            QSignalBlocker block(combo_[1]);
            combo_[1]->setCurrentIndex(combo_[0]->currentIndex() == 0 ? 1 : 0);
        }
        rebuild();
    }

    void swapReferences()
    {
        const int a = combo_[0]->currentIndex(), b = combo_[1]->currentIndex();
        {
            QSignalBlocker blockA(combo_[0]), blockB(combo_[1]);
            combo_[0]->setCurrentIndex(b);
            combo_[1]->setCurrentIndex(a);
        }
        rebuild();
    }

    // Vues et abonnements pour les documents choisis, puis lecture de leurs octets.
    void rebuild()
    {
        HexDocument* wanted[3] = {chosen(combo_[0]), chosen(combo_[1]), chosen(combo_[2])};
        if (wanted[0] == wanted[1]) wanted[1] = nullptr;
        if (wanted[2] == wanted[0] || wanted[2] == wanted[1]) wanted[2] = nullptr;
        if (!wanted[0] || !wanted[1]) wanted[2] = nullptr;
        for (int i = 0; i < 3; ++i) {
            if (docs_[i] == wanted[i] && (pane_[i] || !wanted[i])) continue;
            delete pane_[i];
            editor_[i] = nullptr;
            docs_[i] = wanted[i];
            state_.data[i].reset();
            if (!wanted[i]) continue;
            pane_[i] = createHexPane(ws_, wanted[i]);
            editor_[i] = pane_[i]->findChild<HexEditor*>();
            // Les références ne se modifient pas d'ici : seule la cible reçoit les changements.
            if (i < 2 && editor_[i]) editor_[i]->setReadOnly(true);
            // Trois vues côte à côte : autant d'octets par ligne que la largeur en montre (les adresses
            // diffèrent d'un fichier à l'autre, les lignes n'ont pas à s'aligner).
            if (editor_[i]) editor_[i]->setFitWidth(true);
            panes_->insertWidget(i, pane_[i]);
            connect(wanted[i], &HexDocument::changed, this, &ReportTool::documentChanged, Qt::UniqueConnection);
        }
        const bool ready = docs_[0] && docs_[1];
        hint_->setVisible(!ready);
        body_->setVisible(ready);
        reveal_ = true;
        reload();
    }

    void documentChanged()
    {
        if (isVisible()) refresh_.start();
        else stale_ = true;
    }

    void showEvent(QShowEvent* e) override
    {
        QWidget::showEvent(e);
        if (stale_) reload();
    }

    // Recopie les octets des documents qui ont changé ; A ou B modifié : les changements sont recalculés.
    void reload()
    {
        refresh_.stop();
        stale_ = false;
        error_.clear();
        bool references = false, any = false;
        for (int i = 0; i < 3; ++i) {
            HexDocument* doc = docs_[i];
            if (!doc) {
                any = any || state_.data[i];
                references = references || (i < 2 && state_.data[i]);
                state_.data[i].reset();
                continue;
            }
            if (state_.data[i] && revision_[i] == doc->history().contentRevision()) continue;
            if (!doc->file() || doc->file()->streamed()) {
                error_ = tr("« %1 » est trop gros pour le report de changements : les trois fichiers doivent tenir en mémoire.").arg(doc->name());
                state_.data[i].reset();
            } else {
                state_.data[i] = std::make_shared<const std::vector<uint8_t>>(doc->file()->bytes());
                revision_[i] = doc->history().contentRevision();
            }
            any = true;
            references = references || i < 2;
        }
        if (!any) return refreshView();
        stopJob();
        if (references) {
            model_->reset([this] {
                bool truncated = false;
                auto list = std::make_shared<std::vector<Change>>();
                if (state_.data[0] && state_.data[1]) *list = changes(*state_.data[0], *state_.data[1], &truncated);
                state_.changes = std::move(list);
                state_.truncated = truncated;
                state_.matches.assign(state_.changes->size(), std::nullopt);
            });
            index_ = std::clamp(index_, 0, std::max(0, static_cast<int>(state_.changes->size()) - 1));
        }
        locate();
    }

    void stopJob()
    {
        poll_.stop();
        if (job_) job_->cancel = true;
        job_.reset();
    }

    // (Re)lance la recherche des emplacements dans C pour tous les changements.
    void locate()
    {
        stopJob();
        paused_ = false;
        manual_.reset();
        choice_ = 0;
        finished_ = 0;
        const int rows = static_cast<int>(state_.changes->size());
        state_.matches.assign(state_.changes->size(), std::nullopt);
        if (rows) model_->rowsUpdated(0, rows - 1);
        if (rows && state_.data[0] && state_.data[1] && state_.data[2]) {
            job_ = std::make_shared<Job>();
            job_->priority = static_cast<size_t>(index_);
            (void)QtConcurrent::run(locateAll, job_, state_.data[0], state_.data[1], state_.data[2], state_.changes, static_cast<size_t>(radius_->value()));
            poll_.start();
        }
        refreshView();
    }

    // Résultats arrivés depuis le dernier passage.
    void collect()
    {
        if (!job_) return poll_.stop();
        std::vector<std::pair<size_t, std::vector<Candidate>>> found;
        {
            const std::lock_guard lock(job_->mutex);
            found.swap(job_->found);
        }
        if (found.empty()) return;
        int first = INT_MAX, last = -1;
        bool current = false;
        for (auto& [index, candidates] : found) {
            state_.matches[index] = std::move(candidates);
            first = std::min(first, static_cast<int>(index));
            last = std::max(last, static_cast<int>(index));
            current = current || static_cast<int>(index) == index_;
        }
        finished_ += found.size();
        model_->rowsUpdated(first, last);
        if (finished_ == state_.changes->size()) stopJob();
        if (current || !job_) refreshView();
        else updateSummary();
    }

    const Change* change() const
    {
        return index_ >= 0 && static_cast<size_t>(index_) < state_.changes->size() ? &(*state_.changes)[static_cast<size_t>(index_)] : nullptr;
    }
    const std::vector<Candidate>* proposals() const
    {
        const size_t i = static_cast<size_t>(index_);
        return index_ >= 0 && i < state_.matches.size() && state_.matches[i] ? &*state_.matches[i] : nullptr;
    }
    // Emplacement retenu : celui choisi à la main, sinon la proposition sélectionnée.
    std::optional<Candidate> candidate() const
    {
        if (manual_) return manual_;
        const auto* list = proposals();
        if (list && choice_ >= 0 && static_cast<size_t>(choice_) < list->size()) return (*list)[static_cast<size_t>(choice_)];
        return std::nullopt;
    }

    void selectChange(int index)
    {
        if (index < 0 || static_cast<size_t>(index) >= state_.changes->size()) return;
        index_ = index;
        choice_ = 0;
        manual_.reset();
        if (job_) job_->priority = static_cast<size_t>(index);
        reveal_ = true;
        refreshView();
    }

    void step(bool forward)
    {
        const int count = static_cast<int>(state_.changes->size());
        if (count) selectChange((index_ + (forward ? 1 : count - 1)) % count);
    }

    void chooseCursor()
    {
        const Change* edit = change();
        if (!edit || !editor_[2] || !state_.data[2]) return;
        const uint64_t pos = editor_[2]->hasSelection() ? editor_[2]->selectionBegin() : editor_[2]->cursor();
        manual_ = Locator(*state_.data[0], *state_.data[1], *edit, static_cast<size_t>(radius_->value())).at(*state_.data[2], static_cast<size_t>(pos), true);
        if (!manual_) notice_ = tr("À cette adresse, la plage à remplacer dépasserait la fin de C.");
        reveal_ = true;
        refreshView();
    }

    void updateSummary()
    {
        if (!error_.isEmpty()) return summary_->setText(error_);
        if (!docs_[0] || !docs_[1]) return summary_->clear();
        const size_t count = state_.changes->size();
        if (!count) return summary_->setText(tr("A et B sont identiques : aucun changement à reporter."));
        QString text = tr("Changement %1 sur %2").arg(index_ + 1).arg(count);
        if (state_.truncated) text += tr(" (liste limitée aux %1 premiers)").arg(kMaxChanges);
        text += QStringLiteral("   ·   ");
        if (!docs_[2]) text += tr("Choisissez le fichier cible C.");
        else if (job_) text += tr("Analyse de C : %1 / %2").arg(finished_).arg(count);
        else if (paused_) text += tr("Analyse interrompue.");
        else text += tr("A et B en lecture seule ; les changements sont reportés dans C, en mémoire jusqu'à l'enregistrement.");
        summary_->setText(text);
    }

    // Liste, emplacements, détail, boutons et sélection des trois vues pour le changement courant.
    void refreshView()
    {
        updateSummary();
        stop_->setText(job_ ? tr("Arrêter") : tr("Relancer"));
        stop_->setEnabled(docs_[2] && !state_.changes->empty());
        const Change* edit = change();
        const auto hit = candidate();
        const auto* list = proposals();
        manualB_->setEnabled(edit && state_.data[2]);
        apply_->setEnabled(edit && hit && hit->state != State::Applied);
        apply_->setText(hit && hit->state == State::Applied ? tr("Déjà appliqué") : tr("Appliquer à C"));

        updating_ = true;
        if (edit) table_->setCurrentIndex(model_->index(index_, 0));
        candidates_->clear();
        auto row = [&](const Candidate& c, bool manual) {
            auto* item = new QTreeWidgetItem(candidates_);
            const Verdict verdict = verdictOf(c);
            const int64_t shift = static_cast<int64_t>(c.pos) - static_cast<int64_t>(edit->before.begin);
            item->setText(0, hexAddress(c.pos));
            item->setText(1, tr("%1 %").arg(c.score));
            item->setText(2, QStringLiteral("%1/%2").arg(c.matching).arg(c.context));
            item->setText(3, manual ? tr("Manuel · %1").arg(verdict.text) : verdict.text);
            item->setText(4, QStringLiteral("%1%2").arg(shift < 0 ? QStringLiteral("−") : QStringLiteral("+"), QString::number(shift < 0 ? -shift : shift, 16).toUpper()));
            item->setFont(0, monospaceFont());
            item->setData(0, Qt::UserRole, manual);
            if (verdict.color.isValid()) item->setForeground(3, verdict.color);
            return item;
        };
        if (edit && list)
            for (const auto& c : *list) row(c, false);
        if (edit && manual_) candidates_->setCurrentItem(row(*manual_, true));
        else if (edit && list && static_cast<size_t>(choice_) < list->size()) candidates_->setCurrentItem(candidates_->topLevelItem(choice_));
        updating_ = false;

        QStringList lines;
        if (edit && state_.data[0] && state_.data[1]) {
            lines << tr("A %1 · %2 octet(s) : %3").arg(hexAddress(edit->before.begin)).arg(edit->before.size()).arg(preview(*state_.data[0], edit->before, 16));
            lines << tr("B %1 · %2 octet(s) : %3").arg(hexAddress(edit->after.begin)).arg(edit->after.size()).arg(preview(*state_.data[1], edit->after, 16));
            if (hit && state_.data[2]) {
                lines << tr("C %1 · %2 octet(s) : %3").arg(hexAddress(hit->pos)).arg(hit->len).arg(preview(*state_.data[2], {hit->pos, hit->pos + hit->len}, 16));
                QString verdict = manual_ ? tr("Manuel") : list && ambiguous(*list) ? tr("Ambigu : comparez les emplacements proposés") : verdictOf(*hit).text;
                lines << tr("Score %1 % · %2 voisins identiques sur %3 · %4").arg(hit->score).arg(hit->matching).arg(hit->context).arg(verdict);
            } else if (!docs_[2]) lines << tr("Choisissez le fichier cible C.");
            else if (paused_ && !list) lines << tr("Analyse interrompue. Cliquez sur « Relancer » pour reprendre.");
            else if (!list) lines << tr("Recherche des emplacements dans C…");
            else lines << tr("Aucun emplacement convaincant. Essayez un autre contexte, ou placez le curseur dans C et cliquez sur « Utiliser le curseur de C ».");
        }
        if (!notice_.isEmpty()) lines << notice_;
        notice_.clear();
        detail_->setText(lines.join(QLatin1Char('\n')));

        // Chaque vue montre sa propre zone : les adresses diffèrent d'un fichier à l'autre. Seulement après un
        // choix de l'utilisateur : une retouche à la main dans C ne doit pas lui reprendre le curseur.
        if (!edit || !reveal_) return;
        if (editor_[0]) editor_[0]->selectRange(edit->before.begin, edit->before.end);
        if (editor_[1]) editor_[1]->selectRange(edit->after.begin, edit->after.end);
        if (editor_[2] && hit) editor_[2]->selectRange(hit->pos, hit->pos + hit->len);
        if (hit || !job_) reveal_ = false; // sinon l'emplacement est encore cherché : montré à son arrivée
    }

    void requestApply()
    {
        const Change* edit = change();
        const auto hit = candidate();
        if (!edit || !hit || hit->state == State::Applied || !docs_[2]) return;
        // Un document modifié depuis la dernière analyse : les positions ne valent plus rien.
        for (int i = 0; i < 3; ++i)
            if (!docs_[i] || !state_.data[i] || revision_[i] != docs_[i]->history().contentRevision()) {
                notice_ = tr("Les fichiers ont changé : les positions viennent d'être recalculées, vérifiez-les.");
                return reload();
            }
        const auto* list = proposals();
        const bool resized = hit->len != edit->after.size();
        const bool uncertain = list && ambiguous(*list);
        if (manual_ || hit->weak() || uncertain || resized || choice_ != 0) {
            const QString why = manual_ ? tr("Adresse choisie manuellement.")
                                : hit->state == State::Conflict ? tr("Les octets de C diffèrent de ceux de A et de B.")
                                : uncertain ? tr("Plusieurs emplacements ont des scores proches.")
                                : resized ? tr("La taille de C va changer.")
                                          : tr("Vérifiez cet emplacement avant de continuer.");
            const QString text = why + QStringLiteral("\n\n") +
                                 tr("Adresse dans C : %1\nA attendu : %2\nC actuel : %3 (%4 octets)\nB proposé : %5 (%6 octets)\n\n"
                                    "Seul le fichier C est modifié, en mémoire ; Ctrl+Z annule.")
                                     .arg(hexAddress(hit->pos), preview(*state_.data[0], edit->before, 12),
                                          preview(*state_.data[2], {hit->pos, hit->pos + hit->len}, 12))
                                     .arg(hit->len)
                                     .arg(preview(*state_.data[1], edit->after, 12))
                                     .arg(edit->after.size());
            if (QMessageBox::question(this, tr("Appliquer à C"), text) != QMessageBox::Yes) return;
        }
        const auto& b = *state_.data[1];
        const std::vector<uint8_t> bytes(b.begin() + static_cast<std::ptrdiff_t>(edit->after.begin), b.begin() + static_cast<std::ptrdiff_t>(edit->after.end));
        HexDocument* target = docs_[2];
        QString error;
        bool ok = true;
        if (!resized) ok = target->overwrite(hit->pos, bytes, &error);
        else {
            target->history().beginGroup();
            if (hit->len) ok = target->erase(hit->pos, hit->len, &error);
            if (ok && !bytes.empty()) ok = target->insert(hit->pos, bytes, &error);
            target->history().endGroup();
        }
        notice_ = ok ? tr("Changement reporté dans C en %1 (Ctrl+Z dans la vue C pour annuler).").arg(hexAddress(hit->pos)) : error;
        reveal_ = true;
        reload();
    }

    // Trois fichiers d'essai : un original, sa version modifiée et une cible décalée de 24 octets, dont une
    // zone est répétée à la fin (les mêmes octets que le test du cœur, tests/hex_test.cpp).
    void openExample()
    {
        std::vector<uint8_t> a(1024);
        uint32_t n = 0x14acc3e2u;
        for (auto& v : a) {
            n ^= n << 13;
            n ^= n >> 17;
            n ^= n << 5;
            v = static_cast<uint8_t>(n);
        }
        std::memcpy(a.data(), "DOLLYDBG\0\x01\0\0DATA", 16);
        std::memcpy(a.data() + 48, "REPORT-HEXA-2026", 16);
        std::vector<uint8_t> b = a;
        std::memcpy(b.data() + 48, "EDIT", 4);
        b[105] = 0xAA;
        b[106] = 0xBB;
        b[207] = 0x42;
        std::memcpy(b.data() + 333, "NEW", 3);
        b[475] = 0x76;
        const char* header = "DOLLYDBG VERSION 2......";
        std::vector<uint8_t> c(header, header + 24);
        c.insert(c.end(), a.begin(), a.end());
        c[24 + 43] ^= 0x40;
        c[24 + 207] = 0x42;
        c[24 + 334] ^= 0xFF;
        const std::vector<uint8_t> repeated(c.begin() + 24 + 440, c.begin() + 24 + 512);
        c.insert(c.end(), repeated.begin(), repeated.end());
        const std::pair<const char*, const std::vector<uint8_t>*> files[3] = {{"original.bin", &a}, {"modifie.bin", &b}, {"cible.bin", &c}};
        HexDocument* opened[3];
        for (int i = 0; i < 3; ++i)
            opened[i] = hub_->newDocument(QString::fromLatin1(files[i].first),
                                          QByteArray(reinterpret_cast<const char*>(files[i].second->data()), static_cast<qsizetype>(files[i].second->size())));
        for (int i = 0; i < 3; ++i) {
            QSignalBlocker block(combo_[i]);
            combo_[i]->setCurrentIndex(combo_[i]->findData(QVariant::fromValue<QObject*>(opened[i])));
        }
        index_ = 0;
        rebuild();
        // Ouvrir un document montre l'outil des fichiers : revenir à celui-ci.
        emit ws_.toolRequested(QStringLiteral("hexreport"));
    }

    Workspace& ws_;
    HexHub* hub_;
    QComboBox* combo_[3] = {};
    QSpinBox* radius_;
    QPushButton *stop_, *manualB_, *apply_;
    QLabel *summary_, *hint_, *detail_;
    QSplitter *body_, *panes_;
    QTableView* table_;
    ChangesModel* model_;
    QTreeWidget* candidates_;
    QPointer<QWidget> pane_[3];
    QPointer<HexEditor> editor_[3];
    QPointer<HexDocument> docs_[3];
    uint64_t revision_[3] = {};
    ReportState state_;
    std::shared_ptr<Job> job_;
    size_t finished_ = 0;
    int index_ = 0, choice_ = 0;
    std::optional<Candidate> manual_;
    QString error_, notice_;
    QTimer refresh_, poll_;
    bool paused_ = false, stale_ = false, updating_ = false;
    bool reveal_ = true; // montrer les plages du changement courant dans les trois vues
};

} // namespace

QWidget* createHexReportTool(Workspace& ws) { return new ReportTool(ws); }
