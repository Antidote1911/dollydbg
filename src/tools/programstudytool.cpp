#include "analysistools.h"

#include "emptyhint.h"
#include "framelookup.h"
#include "programstudy.h"
#include "theme.h"

#include <QFileInfo>
#include <QHeaderView>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSortFilterProxyModel>
#include <QTimer>
#include <QTreeView>
#include <QVBoxLayout>

#include <utility>

namespace {

class StudyModel final : public QAbstractTableModel {
public:
    enum Column { Id, Name, Bytes, Kind, Prototype, Count };
    using QAbstractTableModel::QAbstractTableModel;

    void setRows(QJsonArray rows)
    {
        beginResetModel();
        rows_ = std::move(rows);
        endResetModel();
    }

    int columnCount(const QModelIndex& = {}) const override { return Count; }
    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : rows_.size(); }
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override
    {
        if (role != Qt::DisplayRole || orientation != Qt::Horizontal) return {};
        switch (section) {
        case Id: return QStringLiteral("ID");
        case Name: return tr("Fonction");
        case Bytes: return tr("Octets");
        case Kind: return tr("Type");
        case Prototype: return tr("Prototype");
        }
        return {};
    }

    QVariant data(const QModelIndex& index, int role) const override
    {
        if (!index.isValid() || (role != Qt::DisplayRole && role != Qt::UserRole && role != Qt::ToolTipRole)) return {};
        const auto row = rows_.at(index.row()).toObject();
        switch (index.column()) {
        case Id:
            if (role == Qt::UserRole) return row.value("id").toString().mid(1).toInt();
            return row.value("id").toString();
        case Name: return row.value("qualified_name").toString(row.value("name").toString());
        case Bytes: return row.value("body_bytes").toInteger();
        case Kind:
            if (row.value("thunk").toBool()) return tr("Relais");
            return row.value("generated_name").toBool() ? tr("Nom généré") : tr("Nom reconnu");
        case Prototype: {
            const QString prototype = row.value("prototype").toString();
            const QString origin = row.value("prototype_origin").toString();
            if (role == Qt::ToolTipRole && !origin.isEmpty()) return prototype + QLatin1Char('\n') + origin;
            return prototype;
        }
        }
        return {};
    }

    qint64 offset(int row) const { return rows_.at(row).toObject().value("module_offset").toInteger(-1); }

private:
    QJsonArray rows_;
};

class ProgramStudyTool final : public QWidget {
public:
    explicit ProgramStudyTool(Workspace& ws) : ws_(ws)
    {
        auto* layout = new QVBoxLayout(this);
        layout->setContentsMargins(0, 0, 0, 0);
        auto* bar = new QHBoxLayout;
        bar->setContentsMargins(6, 4, 6, 0);
        action_ = new QPushButton(theme::icon("analysis"), tr("Analyser"));
        action_->setObjectName("studyAction");
        bar->addWidget(action_);
        filter_ = new QLineEdit;
        filter_->setObjectName("filter");
        filter_->setClearButtonEnabled(true);
        filter_->setPlaceholderText(tr("Filtrer…"));
        filter_->setAccessibleName(tr("Filtrer les fonctions Ghidra"));
        bar->addWidget(filter_, 1);
        layout->addLayout(bar);
        status_ = new QLabel;
        status_->setObjectName("studyStatus");
        status_->setTextFormat(Qt::PlainText);
        status_->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        status_->setWordWrap(true);
        status_->setMargin(5);
        layout->addWidget(status_);
        overview_ = new QPlainTextEdit;
        overview_->setObjectName("studyOverview");
        overview_->setAccessibleName(tr("Résumé de l’étude Ghidra"));
        overview_->setReadOnly(true);
        overview_->setFixedHeight(overview_->fontMetrics().lineSpacing() * 5 + 12);
        layout->addWidget(overview_);

        auto* view = new QTreeView;
        view->setObjectName("studyFunctions");
        view->setAccessibleName(tr("Fonctions de l’étude Ghidra"));
        view->setRootIsDecorated(false);
        view->setUniformRowHeights(true);
        view->setAlternatingRowColors(true);
        view->setFont(theme::monospaceFont());
        auto* proxy = new QSortFilterProxyModel(view);
        proxy->setSourceModel(&model_);
        proxy->setFilterKeyColumn(-1);
        proxy->setFilterCaseSensitivity(Qt::CaseInsensitive);
        proxy->setSortRole(Qt::UserRole);
        view->setModel(proxy);
        view->setSortingEnabled(true);
        view->sortByColumn(StudyModel::Id, Qt::AscendingOrder);
        const int unit = view->fontMetrics().averageCharWidth();
        view->setColumnWidth(StudyModel::Id, 8 * unit);
        view->setColumnWidth(StudyModel::Name, 24 * unit);
        view->setColumnWidth(StudyModel::Bytes, 10 * unit);
        view->setColumnWidth(StudyModel::Kind, 15 * unit);
        view->setColumnWidth(StudyModel::Prototype, 38 * unit);
        layout->addWidget(view, 1);
        new EmptyHint(view, [this] { return model_.rowCount() ? tr("Aucun nom ne correspond au filtre.") : QString(); });
        connect(filter_, &QLineEdit::textChanged, proxy, &QSortFilterProxyModel::setFilterFixedString);
        connect(view, &QTreeView::activated, this, [this, proxy](const QModelIndex& index) {
            openFunction(model_.offset(proxy->mapToSource(index).row()));
        });
        timer_.setSingleShot(true);
        connect(&timer_, &QTimer::timeout, this, [this] { finish(tr("Délai dépassé pour l’étude Ghidra.")); });
        connect(action_, &QPushButton::clicked, this, [this] {
            if (running_) finish(tr("Étude annulée."));
            else start();
        });
        connect(&ws_, &Workspace::processChanged, this, [this] { reset(); });
        reset();
    }

    ~ProgramStudyTool() override { stop(); }

private:
    void stop()
    {
        timer_.stop();
        if (auto* process = std::exchange(running_, nullptr)) {
            process->disconnect(this);
            FrameLookup::terminate(*process);
            process->deleteLater();
        }
    }

    void finish(const QString& status)
    {
        stop();
        action_->setText(displayed_ ? tr("Relancer") : tr("Analyser"));
        action_->setIcon(theme::icon("analysis"));
        status_->setText(status);
    }

    void reset()
    {
        displayed_ = false;
        model_.setRows({});
        filter_->clear();
        overview_->clear();
        overview_->hide();
        status_->setToolTip({});
        action_->setEnabled(ws_.isOpen());
        finish(ws_.isOpen() ? tr("Analyser le fichier du programme principal avec Ghidra en local.") : tr("Aucun programme ouvert."));
    }

    void start()
    {
        status_->setToolTip({});
        if (GhidraJob::executable().isEmpty())
            return finish(tr("Ghidra indisponible. Vérifiez le dossier du décompilateur ou GHIDRA_INSTALL_DIR."));
        ProgramStudy study(ws_.programStudy());
        const auto ready = study.prepare(ws_, {}, displayed_);
        if (!ready.isEmpty()) return display(ready);
        auto* process = running_ = new QProcess(this);
        study.configure(*process);
        connect(process, &QProcess::finished, this, [this, study, process] {
            if (process == running_) display(study.result(*process));
        });
        connect(process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart) finish(tr("Impossible de lancer Ghidra."));
        });
        action_->setText(tr("Annuler"));
        action_->setIcon(theme::icon("stop"));
        status_->setText(tr("Ghidra analyse le programme…"));
        timer_.start(ProgramStudy::timeoutMs());
        process->start();
    }

    void display(const QString& result)
    {
        if (result.startsWith("error:")) {
            const auto detail = result.mid(6).trimmed();
            status_->setToolTip(detail.toHtmlEscaped());
            return finish(tr("Échec de l’étude Ghidra. %1").arg(detail.simplified().left(160)));
        }
        auto& cache = ws_.programStudy();
        const auto& report = cache.report;
        const auto samples = [&](const char* key) {
            QStringList names;
            for (const auto& name : report.value(key).toArray()) names << name.toString();
            return names.isEmpty() ? QStringLiteral("—") : names.join(QStringLiteral(", "));
        };
        displayed_ = true;
        model_.setRows(report.value("index").toArray());
        const QString title = QFileInfo(cache.path).fileName() + " · " + report.value("format").toString()
                            + " · " + report.value("language").toString();
        overview_->setPlainText(title + '\n' + tr("Bibliothèques (extrait) — %1").arg(samples("library_sample"))
                                + '\n' + tr("Imports (extrait) — %1").arg(samples("import_sample")));
        overview_->show();
        QString status = tr("%1 fonctions indexées sur %2, dont %3 relais au total.")
                             .arg(model_.rowCount()).arg(report.value("function_count").toInteger()).arg(report.value("local_thunk_count").toInteger());
        if (report.value("analysis_timed_out").toBool()) status += ' ' + tr("Étude partielle, délai d’analyse atteint.");
        finish(status);
    }

    void openFunction(qint64 offset)
    {
        const auto module = ws_.process().mainModule();
        if (module && offset >= 0 && uint64_t(offset) < module->size) {
            const auto address = module->base + uint64_t(offset);
            for (const auto& region : ws_.process().regions()) {
                if (region.executable && region.base <= address && address < region.end()) {
                    emit ws_.codeRequested(address);
                    return;
                }
            }
        }
        status_->setText(tr("Cette fonction n’a pas d’adresse exécutable dans le module courant."));
    }

    Workspace& ws_;
    StudyModel model_;
    QTimer timer_;
    QProcess* running_ = nullptr;
    QPushButton* action_;
    QLineEdit* filter_;
    QLabel* status_;
    QPlainTextEdit* overview_;
    bool displayed_ = false;
};

} // namespace

QWidget* createProgramStudyTool(Workspace& ws) { return new ProgramStudyTool(ws); }
