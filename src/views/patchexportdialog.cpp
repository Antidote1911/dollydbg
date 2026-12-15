#include "patchexportdialog.h"

#include "patcher.hpp"
#include "payload.hpp"
#include "process.hpp"
#include "stubform.h"
#include "workspace.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <fstream>
#include <map>

using namespace cm;

namespace {

QString hexText(const QByteArray& b, int max = 16)
{
    QString s = QString::fromLatin1(b.left(max).toHex(' ').toUpper());
    return b.size() > max ? s + QStringLiteral(" …") : s;
}

std::vector<uint8_t> bytes(const QByteArray& b) { return {b.begin(), b.end()}; }

// Patchs appliqués (octets relus dans le processus) puis enregistrés, repérés par module et décalage.
// Ceux hors de tout module (mémoire allouée) ne peuvent être ni dans un fichier ni retrouvés au lancement.
QList<PatchExportDialog::Patch> collect(Workspace& ws, int* skipped)
{
    QList<PatchExportDialog::Patch> out;
    *skipped = 0;
    Process& proc = ws.process();
    const bool live = proc.isOpen() && proc.isAlive();
    const auto mods = live ? proc.modules() : std::vector<ModuleInfo>{};
    auto pathOf = [&mods](const QString& name) {
        for (const auto& m : mods)
            if (QString::fromStdString(m.name).compare(name, Qt::CaseInsensitive) == 0) return QString::fromStdString(m.path);
        return QString();
    };
    for (auto& [a, orig] : *ws.patches()) {
        QByteArray cur(static_cast<qsizetype>(orig.size()), 0);
        const auto m = live ? proc.moduleAt(a) : std::nullopt;
        if (!m || !proc.readExact(a, cur.data(), orig.size())) {
            ++*skipped;
            continue;
        }
        out.append({QString::fromStdString(m->name), QString::fromStdString(m->path), a - m->base,
                    QByteArray(reinterpret_cast<const char*>(orig.data()), static_cast<qsizetype>(orig.size())), cur});
    }
    static const QRegularExpression expr(QStringLiteral(R"re(^"([^"]+)"\+([0-9A-Fa-f]+)$)re"));
    for (const auto& p : ws.savedPatches()) {
        const auto match = expr.match(p.address.trimmed());
        if (!match.hasMatch() || p.original.size() != p.patched.size() || p.original.isEmpty()) {
            ++*skipped;
            continue;
        }
        out.append({match.captured(1), pathOf(match.captured(1)), match.captured(2).toULongLong(nullptr, 16), p.original, p.patched});
    }
    std::sort(out.begin(), out.end(), [](const auto& x, const auto& y) {
        return x.module != y.module ? x.module < y.module : x.offset < y.offset;
    });
    return out;
}

bool isPe(const QString& path)
{
    QFile f(path);
    return f.open(QIODevice::ReadOnly) && f.read(2) == "MZ";
}

} // namespace

PatchExportDialog::PatchExportDialog(Workspace& ws, QWidget* parent) : QDialog(parent), ws_(ws)
{
    setWindowTitle(tr("Générer un patcher ou un loader"));
    resize(820, 720);
    int skipped = 0;
    patches_ = collect(ws, &skipped);
    Process& proc = ws.process();
    program_ = QString::fromStdString(proc.name());
    QString programPath = QString::fromStdString(proc.path());

    auto* lay = new QVBoxLayout(this);
    auto* intro = new QLabel(tr("Un exécutable <b>sans aucune dépendance</b>, avec la même fenêtre que les trainers, "
                                "qui reproduit les patchs cochés ci-dessous sur une autre machine."));
    intro->setWordWrap(true);
    lay->addWidget(intro);
    auto* top = new QFormLayout;
    mode_ = new QComboBox;
    mode_->addItem(tr("Patcher : modifie le fichier sur le disque"));
    mode_->addItem(tr("Loader : lance le programme et le patche en mémoire"));
    top->addRow(tr("Type :"), mode_);
    lay->addLayout(top);
    modeHint_ = new QLabel;
    modeHint_->setWordWrap(true);
    modeHint_->setObjectName("Dim");
    lay->addWidget(modeHint_);

    list_ = new QTreeWidget;
    list_->setRootIsDecorated(false);
    list_->setHeaderLabels({tr("Module"), tr("Décalage"), tr("Origine"), tr("Modifié")});
    list_->header()->resizeSection(0, 200);
    list_->header()->resizeSection(1, 100);
    list_->header()->resizeSection(2, 220);
    for (int i = 0; i < patches_.size(); ++i) {
        const auto& p = patches_[i];
        auto* it = new QTreeWidgetItem(list_, {p.module, QString::number(p.offset, 16).toUpper(), hexText(p.before), hexText(p.after)});
        it->setCheckState(0, Qt::Checked);
        it->setData(0, Qt::UserRole, i);
        it->setToolTip(2, QString::fromLatin1(p.before.toHex(' ').toUpper()));
        it->setToolTip(3, QString::fromLatin1(p.after.toHex(' ').toUpper()));
    }
    list_->setMinimumHeight(140);
    lay->addWidget(list_, 1);
    if (skipped) {
        auto* note = new QLabel(tr("%n patch(s) hors module ou illisible(s) ignoré(s).", nullptr, skipped));
        note->setObjectName("Dim");
        lay->addWidget(note);
    }

    // Patcher : un seul fichier modifié.
    patcherBox_ = new QWidget;
    auto* pf = new QFormLayout(patcherBox_);
    pf->setContentsMargins(0, 0, 0, 0);
    module_ = new QComboBox;
    QStringList names;
    for (const auto& p : patches_)
        if (!names.contains(p.module, Qt::CaseInsensitive)) names << p.module;
    module_->addItems(names);
    moduleFile_ = new QLineEdit;
    auto* browse = new QPushButton(tr("Parcourir…"));
    browse->setAutoDefault(false);
    auto* fileRow = new QHBoxLayout;
    fileRow->addWidget(moduleFile_, 1);
    fileRow->addWidget(browse);
    pf->addRow(tr("Module à patcher :"), module_);
    pf->addRow(tr("Fichier d'origine :"), fileRow);
    backup_ = new QCheckBox(tr("Garder une copie .bak du fichier avant de le modifier"));
    backup_->setChecked(true);
    pf->addRow(QString(), backup_);
    lay->addWidget(patcherBox_);

    // Loader : ligne de commande du programme lancé.
    loaderBox_ = new QWidget;
    auto* lf = new QFormLayout(loaderBox_);
    lf->setContentsMargins(0, 0, 0, 0);
    arguments_ = new QLineEdit;
    arguments_->setPlaceholderText(tr("Facultatif : arguments passés au programme (\"…\" pour grouper)"));
    lf->addRow(tr("Arguments :"), arguments_);
    lay->addWidget(loaderBox_);

    target_ = new QLineEdit;
    const QString folder = programPath.isEmpty() ? QDir::homePath() : QFileInfo(programPath).absolutePath();
    form_ = new StubForm(tr("Patcher"), QString(), tr("Fichier à modifier :"), target_, QStringLiteral("patcher"), folder);
    lay->addWidget(form_);
    form_->setWindows(isPe(programPath.isEmpty() && !patches_.isEmpty() ? patches_.first().path : programPath));

    auto* box = new QDialogButtonBox(QDialogButtonBox::Cancel);
    auto* gen = box->addButton(tr("Générer"), QDialogButtonBox::ActionRole);
    gen->setObjectName("primary");
    gen->setDefault(true);
    gen->setEnabled(!patches_.isEmpty());
    lay->addWidget(box);

    connect(mode_, &QComboBox::currentIndexChanged, this, &PatchExportDialog::modeChanged);
    connect(module_, &QComboBox::currentIndexChanged, this, &PatchExportDialog::moduleChanged);
    connect(browse, &QPushButton::clicked, this, [this] {
        const QString p = QFileDialog::getOpenFileName(this, tr("Fichier du module %1").arg(module_->currentText()),
                                                       StubForm::fullPath(moduleFile_->text().trimmed()));
        if (!p.isEmpty()) moduleFile_->setText(StubForm::shortPath(p));
    });
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(gen, &QPushButton::clicked, this, &PatchExportDialog::generate);
    // Un seul module : le patcher suffit ; plusieurs, ou une image décompressée en mémoire : le loader.
    const bool memoryOnly = std::any_of(patches_.begin(), patches_.end(), [](const Patch& p) { return p.path.isEmpty(); });
    mode_->setCurrentIndex(names.size() > 1 || memoryOnly ? 1 : 0);
    modeChanged();
}

bool PatchExportDialog::loader() const { return mode_->currentIndex() == 1; }

void PatchExportDialog::modeChanged()
{
    patcherBox_->setVisible(!loader());
    loaderBox_->setVisible(loader());
    if (loader()) {
        modeHint_->setText(tr("Le loader se place à côté du programme et le lance : les patchs sont écrits en mémoire à chaque "
                              "lancement, le fichier reste intact. Il attend que les octets d'origine soient présents (programme "
                              "compressé, bibliothèque chargée plus tard) et n'écrit rien sur une autre version."));
        form_->setTargetLabel(tr("Programme à lancer :"));
        target_->setPlaceholderText(tr("Nom du programme, ex : programme.exe"));
        target_->setText(program_);
        form_->setTitle(tr("Loader %1").arg(program_));
    } else {
        modeHint_->setText(tr("Le patcher modifie un seul fichier, celui du module choisi : seuls les patchs cochés de ce module "
                              "sont repris. Il vérifie que le fichier est bien celui d'origine et peut le rétablir."));
        form_->setTargetLabel(tr("Fichier à modifier :"));
        target_->setPlaceholderText(tr("Nom du fichier à modifier, ex : programme.exe"));
        moduleChanged();
    }
}

void PatchExportDialog::moduleChanged()
{
    const QString name = module_->currentText();
    QString path;
    for (const auto& p : patches_)
        if (p.module.compare(name, Qt::CaseInsensitive) == 0 && !p.path.isEmpty()) path = p.path;
    moduleFile_->setText(StubForm::shortPath(path));
    moduleFile_->setPlaceholderText(path.isEmpty() ? tr("Module introuvable sur le disque : choisissez son fichier") : QString());
    if (loader()) return;
    target_->setText(path.isEmpty() ? name : QFileInfo(path).fileName());
    form_->setTitle(tr("Patch %1").arg(target_->text()));
}

QList<PatchExportDialog::Patch> PatchExportDialog::checked() const
{
    QList<Patch> out;
    for (int i = 0; i < list_->topLevelItemCount(); ++i) {
        auto* it = list_->topLevelItem(i);
        if (it->checkState(0) == Qt::Checked) out.append(patches_[it->data(0, Qt::UserRole).toInt()]);
    }
    return out;
}

void PatchExportDialog::generate()
{
    const QList<Patch> patches = checked();
    if (patches.isEmpty()) {
        QMessageBox::warning(this, windowTitle(), tr("Cochez au moins un patch."));
        return;
    }
    if (loader() ? generateLoader(patches) : generatePatcher(patches)) accept();
}

bool PatchExportDialog::generateLoader(const QList<Patch>& patches)
{
    LoaderConfig cfg;
    cfg.targetName = target_->text().trimmed().toStdString();
    cfg.arguments = arguments_->text().trimmed().toStdString();
    if (!validTargetName(cfg.targetName)) {
        QMessageBox::warning(this, tr("Loader"), tr("Indiquez le nom du programme à lancer, sans dossier."));
        return false;
    }
    for (const auto& p : patches) cfg.patches.push_back({p.module.toStdString(), p.offset, bytes(p.before), bytes(p.after)});
    if (!form_->fill(cfg.look)) return false;
    const std::string stub = form_->stub();
    if (stub.empty()) return false;
    const QString out = form_->output();
    std::string err;
    if (!buildLoader(stub, QDir::toNativeSeparators(out).toStdString(), cfg, &err)) {
        QMessageBox::critical(this, tr("Loader"), QString::fromStdString(err));
        return false;
    }
    const QString packed = form_->finishCompression(out);
    QMessageBox::information(this, tr("Loader généré"),
                             tr("Loader créé :\n%1\n\n%2 patch(s). Placez-le à côté de « %3 » et lancez-le à la place du programme.")
                                     .arg(out)
                                     .arg(cfg.patches.size())
                                     .arg(QString::fromStdString(cfg.targetName)) +
                                 (packed.isEmpty() ? QString() : QStringLiteral("\n\n") + packed));
    return true;
}

bool PatchExportDialog::generatePatcher(const QList<Patch>& all)
{
    const QString module = module_->currentText(), path = StubForm::fullPath(moduleFile_->text().trimmed());
    QList<Patch> patches;
    for (const auto& p : all)
        if (p.module.compare(module, Qt::CaseInsensitive) == 0) patches.append(p);
    if (patches.isEmpty()) {
        QMessageBox::warning(this, tr("Patcher"), tr("Aucun patch coché dans le module %1.").arg(module));
        return false;
    }
    if (path.isEmpty() || !QFileInfo(path).isFile()) {
        QMessageBox::warning(this, tr("Patcher"), tr("Choisissez le fichier d'origine du module %1.").arg(module));
        return false;
    }
    PatcherConfig cfg;
    cfg.targetName = target_->text().trimmed().toStdString();
    cfg.backup = backup_->isChecked();
    if (!validTargetName(cfg.targetName)) {
        QMessageBox::warning(this, tr("Patcher"), tr("Indiquez le nom du fichier à modifier, sans dossier."));
        return false;
    }
    const QString out = form_->output();
    if (QFileInfo(out) == QFileInfo(path)) {
        QMessageBox::warning(this, tr("Patcher"), tr("Le patcher écraserait le fichier du module : changez le fichier de sortie."));
        return false;
    }

    // Adresses du module -> décalages dans le fichier ; le fichier doit contenir les octets d'origine.
    const std::string file = QDir::toNativeSeparators(path).toStdString();
    std::ifstream in(cm::pathFromUtf8(file), std::ios::binary);
    if (!in) {
        QMessageBox::warning(this, tr("Patcher"), tr("Impossible de lire %1.").arg(path));
        return false;
    }
    const uint64_t size = QFileInfo(path).size();
    std::map<uint64_t, std::vector<uint8_t>> overlay; // décalage -> octets modifiés
    const QString useLoader = tr("\n\nUn programme compressé (UPX…) n'a pas ces octets dans son fichier : choisissez le loader.");
    for (const auto& p : patches) {
        const auto at = imageFileOffset(file, p.offset);
        if (!at || *at + static_cast<uint64_t>(p.before.size()) > size) {
            QMessageBox::warning(this, tr("Patcher"),
                                 tr("Le patch %1+%2 n'a pas d'équivalent dans le fichier (données créées en mémoire).")
                                         .arg(module, QString::number(p.offset, 16).toUpper()) + useLoader);
            return false;
        }
        std::vector<uint8_t> cur(static_cast<size_t>(p.before.size()));
        in.seekg(static_cast<std::streamoff>(*at));
        in.read(reinterpret_cast<char*>(cur.data()), static_cast<std::streamsize>(cur.size()));
        if (!in || cur != bytes(p.before)) {
            in.clear();
            QMessageBox::warning(this, tr("Patcher"),
                                 (cur == bytes(p.after) ? tr("Le fichier contient déjà le patch %1+%2 : choisissez le fichier d'origine.")
                                                        : tr("Les octets du fichier au patch %1+%2 ne sont pas ceux d'origine."))
                                         .arg(module, QString::number(p.offset, 16).toUpper()) +
                                     (cur == bytes(p.after) ? QString() : useLoader));
            return false;
        }
        overlay[*at] = bytes(p.after);
    }

    if (!form_->fill(cfg.look)) return false;
    const std::string stub = form_->stub();
    if (stub.empty()) return false;
    auto readFile = [&in](uint64_t at, uint8_t* to, size_t n) -> size_t {
        in.clear();
        in.seekg(static_cast<std::streamoff>(at));
        in.read(reinterpret_cast<char*>(to), static_cast<std::streamsize>(n));
        return static_cast<size_t>(in.gcount());
    };
    const PatchInput original{size, readFile};
    const PatchInput patched{size, [&](uint64_t at, uint8_t* to, size_t n) {
                                 const size_t got = readFile(at, to, n);
                                 for (const auto& [o, b] : overlay)
                                     for (size_t k = 0; k < b.size(); ++k)
                                         if (o + k >= at && o + k < at + got) to[o + k - at] = b[k];
                                 return got;
                             }};
    std::string err;
    QGuiApplication::setOverrideCursor(Qt::WaitCursor);
    const bool ok = diffForPatch(original, patched, cfg, &err) && buildPatcher(stub, QDir::toNativeSeparators(out).toStdString(), cfg, &err);
    QGuiApplication::restoreOverrideCursor();
    if (!ok) {
        QMessageBox::critical(this, tr("Patcher"), QString::fromStdString(err));
        return false;
    }
    const QString packed = form_->finishCompression(out);
    QMessageBox::information(this, tr("Patcher généré"),
                             tr("Patcher créé :\n%1\n\n%2 plage(s) modifiée(s). Placez-le à côté de « %3 » et lancez-le.")
                                     .arg(out)
                                     .arg(cfg.chunks.size())
                                     .arg(QString::fromStdString(cfg.targetName)) +
                                 (packed.isEmpty() ? QString() : QStringLiteral("\n\n") + packed));
    return true;
}
