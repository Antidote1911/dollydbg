// Repris de CheatMagic (licence MIT).
#include "trainerdialog.h"

#include "trainer.hpp"

#include <QCheckBox>
#include <QColorDialog>
#include <QComboBox>
#include <QCoreApplication>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFile>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QImage>
#include <QImageReader>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QTableWidget>
#include <QVBoxLayout>

using namespace cm;

namespace {
enum Col { ColInclude, ColName, ColAction, ColValue, ColMods, ColKey, ColCount };
}

QString TrainerDialog::stubDirectory()
{
    const QString app = QCoreApplication::applicationDirPath();
    for (const QString& c : {app + "/stubs", app + "/../lib/dollydebug/stubs", app + "/../share/dollydebug/stubs", app + "/../stubs"})
        if (QDir(c).exists()) return QDir(c).absolutePath();
    return app + "/stubs";
}

TrainerDialog::TrainerDialog(const std::vector<CheatEntry>& entries, const QString& processName, QWidget* parent)
    : QDialog(parent), entries_(entries)
{
    setWindowTitle(tr("Générer un trainer autonome"));
    resize(900, 720);
    auto* lay = new QVBoxLayout(this);
    auto* intro = new QLabel(tr("Le trainer est un petit exécutable <b>sans aucune dépendance</b>, avec une fenêtre façon "
                                "« keygen » (scroller, musique tracker) : il attend le jeu, puis active les cheats par "
                                "raccourcis clavier globaux ou d'un clic."));
    intro->setWordWrap(true);
    lay->addWidget(intro);
    auto* form = new QFormLayout;
    title_ = new QLineEdit(processName.isEmpty() ? tr("Mon trainer") : tr("Trainer %1").arg(processName));
    process_ = new QLineEdit(processName);
    process_->setPlaceholderText(tr("Nom de l'exécutable du jeu, ex : game.exe"));
    about_ = new QPlainTextEdit;
    about_->setPlaceholderText(tr("Texte affiché dans le trainer (auteur, version du jeu…)"));
    about_->setMaximumHeight(60);
    platform_ = new QComboBox;
    const QString dir = stubDirectory();
    struct Plat {
        QString label, file, ext;
    };
    for (const Plat& p : {Plat{tr("Linux (x86-64, statique)"), "trainer-stub-linux", ""},
                          Plat{tr("Windows (x64 .exe)"), "trainer-stub-windows.exe", ".exe"}}) {
        QString path = dir + "/" + p.file;
        bool ok = QFileInfo::exists(path);
        platform_->addItem(ok ? p.label : p.label + tr(" — stub absent"), QStringList{path, p.ext});
    }
#ifdef _WIN32
    platform_->setCurrentIndex(1);
#endif
    output_ = new QLineEdit;
    auto* browse = new QPushButton(tr("Parcourir…"));
    auto* outRow = new QHBoxLayout;
    outRow->addWidget(output_, 1);
    outRow->addWidget(browse);
    form->addRow(tr("Titre :"), title_);
    form->addRow(tr("Processus du jeu :"), process_);
    form->addRow(tr("À propos :"), about_);
    music_ = new QLineEdit;
    music_->setPlaceholderText(tr("Facultatif : module tracker .xm, .mod ou .s3m joué en boucle"));
    music_->setClearButtonEnabled(true);
    auto* browseMusic = new QPushButton(tr("Parcourir…"));
    auto* musicRow = new QHBoxLayout;
    musicRow->addWidget(music_, 1);
    musicRow->addWidget(browseMusic);
    // Champ « fichier image » avec bouton Parcourir.
    auto imageRow = [this](QLineEdit*& edit, const QString& placeholder, const QString& caption) {
        edit = new QLineEdit;
        edit->setPlaceholderText(placeholder);
        edit->setClearButtonEnabled(true);
        auto* btn = new QPushButton(tr("Parcourir…"));
        auto* row = new QHBoxLayout;
        row->addWidget(edit, 1);
        row->addWidget(btn);
        connect(btn, &QPushButton::clicked, this, [this, edit, caption] {
            QStringList exts;
            for (const QByteArray& f : QImageReader::supportedImageFormats()) exts << "*." + QString::fromLatin1(f);
            QString p = QFileDialog::getOpenFileName(this, caption, edit->text(),
                                                     tr("Images (%1);;Tous les fichiers (*)").arg(exts.join(' ')));
            if (!p.isEmpty()) edit->setText(p);
        });
        return row;
    };
    auto* bannerRow = imageRow(banner_, tr("Facultatif : image affichée en en-tête à la place du titre (%1×%2 max, transparence gérée)")
                                            .arg(kTrainerBannerMaxW).arg(kTrainerBannerMaxH),
                               tr("Logo du trainer"));
    auto* iconRow = imageRow(icon_, tr("Facultatif : icône de la fenêtre et du .exe Windows (image carrée)"), tr("Icône du trainer"));
    accentBtn_ = new QPushButton;
    accentBtn_->setFixedWidth(120);
    updateAccentButton();
    form->addRow(tr("Musique :"), musicRow);
    form->addRow(tr("Logo :"), bannerRow);
    form->addRow(tr("Icône :"), iconRow);
    form->addRow(tr("Couleur d'accent :"), accentBtn_);
    form->addRow(tr("Plateforme cible :"), platform_);
    form->addRow(tr("Fichier de sortie :"), outRow);
    lay->addLayout(form);

    table_ = new QTableWidget(0, ColCount);
    table_->setHorizontalHeaderLabels(
        {tr("Inclure"), tr("Nom du cheat"), tr("Action"), tr("Valeur"), tr("Modificateurs"), tr("Raccourci")});
    table_->horizontalHeaderItem(ColMods)->setToolTip(
        tr("Touches à maintenir avec le raccourci. Une lettre ou un chiffre seul se déclenche dès qu'on le tape en "
           "jeu : ajoutez-lui Ctrl, Alt ou Maj."));
    table_->horizontalHeader()->setSectionResizeMode(ColName, QHeaderView::Stretch);
    table_->verticalHeader()->hide();
    int nextKey = 1;
    for (size_t i = 0; i < entries_.size(); ++i) {
        const auto& e = entries_[i];
        if (e.kind == CheatEntry::Group) continue; // les groupes ne font qu'organiser la table
        int r = table_->rowCount();
        table_->insertRow(r);
        auto* inc = new QTableWidgetItem;
        inc->setCheckState(Qt::Checked);
        inc->setData(Qt::UserRole, static_cast<int>(i));
        table_->setItem(r, ColInclude, inc);
        table_->setItem(r, ColName, new QTableWidgetItem(e.description));
        auto* action = new QComboBox;
        if (e.kind == CheatEntry::Script) {
            action->addItem(QString::fromUtf8(trainerActionLabel(TrainerAction::ToggleScript)),
                            static_cast<int>(TrainerAction::ToggleScript));
        } else {
            for (auto a : {TrainerAction::ToggleFreeze, TrainerAction::SetValue, TrainerAction::AddValue}) {
                if (a == TrainerAction::AddValue && !isNumeric(e.type)) continue;
                action->addItem(QString::fromUtf8(trainerActionLabel(a)), static_cast<int>(a));
            }
        }
        table_->setCellWidget(r, ColAction, action);
        auto* val = new QTableWidgetItem(e.kind == CheatEntry::Script ? QString() : (e.display == "??" ? "" : e.display));
        if (e.kind == CheatEntry::Script) val->setFlags(Qt::NoItemFlags);
        table_->setItem(r, ColValue, val);
        auto* mods = new QComboBox;
        for (uint16_t m : {uint16_t(0), kHotkeyCtrl, kHotkeyAlt, kHotkeyShift, uint16_t(kHotkeyCtrl | kHotkeyAlt),
                           uint16_t(kHotkeyCtrl | kHotkeyShift), uint16_t(kHotkeyAlt | kHotkeyShift), kHotkeyModMask}) {
            QString label = QString::fromStdString(hotkeyModsName(m));
            label.chop(1); // « + » final
            mods->addItem(m ? label : QString::fromStdString(hotkeyName(HotKey::None)), m);
        }
        table_->setCellWidget(r, ColMods, mods);
        auto* key = new QComboBox;
        for (auto k : allHotkeys()) key->addItem(QString::fromStdString(hotkeyName(k)), static_cast<int>(k));
        if (nextKey <= 12) key->setCurrentIndex(nextKey++);
        table_->setCellWidget(r, ColKey, key);
    }
    table_->resizeColumnsToContents();
    table_->horizontalHeader()->setSectionResizeMode(ColName, QHeaderView::Stretch);
    lay->addWidget(table_, 1);
    auto* box = new QDialogButtonBox(QDialogButtonBox::Cancel);
    auto* gen = box->addButton(tr("Générer le trainer"), QDialogButtonBox::AcceptRole);
    gen->setObjectName("primary");
    lay->addWidget(box);

    auto updateOutput = [this] {
        QString ext = platform_->currentData().toStringList().value(1);
        QString base = title_->text().trimmed();
        base.replace(QRegularExpression(QStringLiteral("[^A-Za-z0-9_\\-]+")), QStringLiteral("_"));
        if (base.isEmpty()) base = "trainer";
        QString dirPath = output_->text().isEmpty() ? QDir::homePath() : QFileInfo(output_->text()).absolutePath();
        output_->setText(dirPath + "/" + base + ext);
    };
    updateOutput();
    connect(platform_, &QComboBox::currentIndexChanged, this, updateOutput);
    connect(title_, &QLineEdit::editingFinished, this, updateOutput);
    connect(browse, &QPushButton::clicked, this, [this] {
        QString p = QFileDialog::getSaveFileName(this, tr("Enregistrer le trainer"), output_->text());
        if (!p.isEmpty()) output_->setText(p);
    });
    connect(browseMusic, &QPushButton::clicked, this, [this] {
        QString p = QFileDialog::getOpenFileName(this, tr("Musique du trainer"), music_->text(),
                                                 tr("Modules tracker (*.xm *.mod *.s3m);;Tous les fichiers (*)"));
        if (!p.isEmpty()) music_->setText(p);
    });
    connect(accentBtn_, &QPushButton::clicked, this, [this] {
        QColor c = QColorDialog::getColor(accent_, this, tr("Couleur d'accent du trainer"));
        if (c.isValid()) {
            accent_ = c;
            updateAccentButton();
        }
    });
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(gen, &QPushButton::clicked, this, &TrainerDialog::generate);
}

void TrainerDialog::updateAccentButton()
{
    accentBtn_->setText(accent_.name().toUpper());
    accentBtn_->setStyleSheet(QStringLiteral("background-color: %1; color: %2; font-weight: bold;")
                                  .arg(accent_.name(), accent_.lightness() > 140 ? "#000000" : "#ffffff"));
}

void TrainerDialog::generate()
{
    TrainerConfig cfg;
    cfg.title = title_->text().trimmed().toStdString();
    cfg.processName = process_->text().trimmed().toStdString();
    cfg.about = about_->toPlainText().trimmed().toStdString();
    if (cfg.processName.empty()) {
        QMessageBox::warning(this, tr("Trainer"), tr("Indiquez le nom du processus du jeu."));
        return;
    }
    for (int r = 0; r < table_->rowCount(); ++r) {
        if (table_->item(r, ColInclude)->checkState() != Qt::Checked) continue;
        const auto& e = entries_[static_cast<size_t>(table_->item(r, ColInclude)->data(Qt::UserRole).toInt())];
        TrainerCheat c;
        c.name = table_->item(r, ColName)->text().toStdString();
        c.action = static_cast<TrainerAction>(static_cast<QComboBox*>(table_->cellWidget(r, ColAction))->currentData().toInt());
        c.key = makeHotkey(static_cast<HotKey>(static_cast<QComboBox*>(table_->cellWidget(r, ColKey))->currentData().toInt()),
                           static_cast<uint16_t>(static_cast<QComboBox*>(table_->cellWidget(r, ColMods))->currentData().toUInt()));
        c.address = e.address.toStdString();
        c.type = e.type;
        c.hex = e.hex;
        c.sign = e.sign;
        c.value = table_->item(r, ColValue)->text().trimmed().toStdString();
        c.script = e.script.toStdString();
        if (c.action != TrainerAction::ToggleScript && !encodeValue(c.type, c.value, c.hex)) {
            QMessageBox::warning(this, tr("Trainer"),
                                 tr("Valeur invalide pour « %1 » : « %2 »").arg(QString::fromStdString(c.name),
                                                                               QString::fromStdString(c.value)));
            return;
        }
        if (c.key == HotKey::None)
            if (QMessageBox::question(this, tr("Trainer"),
                                      tr("« %1 » n'a pas de raccourci : il ne pourra pas être activé. Continuer ?")
                                          .arg(QString::fromStdString(c.name))) != QMessageBox::Yes)
                return;
        cfg.cheats.push_back(std::move(c));
    }
    if (cfg.cheats.empty()) {
        QMessageBox::warning(this, tr("Trainer"), tr("Aucun cheat sélectionné."));
        return;
    }
    cfg.accent = static_cast<uint32_t>(accent_.rgb() & 0xFFFFFF);
    if (const QString musicPath = music_->text().trimmed(); !musicPath.isEmpty()) {
        QFile f(musicPath);
        if (!f.open(QIODevice::ReadOnly)) {
            QMessageBox::warning(this, tr("Trainer"), tr("Impossible de lire la musique :\n%1").arg(musicPath));
            return;
        }
        if (f.size() > static_cast<qint64>(kMaxTrainerMusic)) {
            QMessageBox::warning(this, tr("Trainer"), tr("Module trop volumineux (32 Mo maximum)."));
            return;
        }
        const QByteArray data = f.readAll();
        // Formats lus par le trainer : FastTracker 2 (.xm), Scream Tracker 3 (.s3m), ProTracker (.mod).
        const bool known = data.startsWith("Extended Module: ") || data.mid(44, 4) == "SCRM" ||
                           (data.size() > 1084 && QByteArrayList{"M.K.", "M!K!", "FLT4", "4CHN", "6CHN", "8CHN"}.contains(data.mid(1080, 4)));
        if (!known &&
            QMessageBox::question(this, tr("Trainer"),
                                  tr("« %1 » ne ressemble pas à un module .xm, .s3m ou .mod : le trainer risque de "
                                     "rester muet. Continuer ?")
                                      .arg(QFileInfo(musicPath).fileName())) != QMessageBox::Yes)
            return;
        cfg.music.assign(data.begin(), data.end());
    }
    // Les images sont décodées et redimensionnées ici : le stub ne contient aucun décodeur.
    if (const QString path = banner_->text().trimmed(); !path.isEmpty()) {
        QImage img(path);
        if (img.isNull()) {
            QMessageBox::warning(this, tr("Trainer"), tr("Impossible de lire le logo :\n%1").arg(path));
            return;
        }
        if (img.width() > kTrainerBannerMaxW || img.height() > kTrainerBannerMaxH)
            img = img.scaled(kTrainerBannerMaxW, kTrainerBannerMaxH, Qt::KeepAspectRatio, Qt::SmoothTransformation);
        img = img.convertToFormat(QImage::Format_RGBA8888);
        cfg.bannerW = static_cast<uint16_t>(img.width());
        cfg.bannerH = static_cast<uint16_t>(img.height());
        cfg.banner.reserve(static_cast<size_t>(img.width()) * img.height() * 4);
        for (int y = 0; y < img.height(); ++y)
            cfg.banner.insert(cfg.banner.end(), img.constScanLine(y), img.constScanLine(y) + img.width() * 4);
    }
    if (const QString path = icon_->text().trimmed(); !path.isEmpty()) {
        const QImage img(path);
        if (img.isNull()) {
            QMessageBox::warning(this, tr("Trainer"), tr("Impossible de lire l'icône :\n%1").arg(path));
            return;
        }
        for (int size : kTrainerIconSizes) {
            // Format_ARGB32 = octets B, G, R, A sur les machines petit-boutistes (x86).
            const QImage sc = img.scaled(size, size, Qt::IgnoreAspectRatio, Qt::SmoothTransformation)
                                  .convertToFormat(QImage::Format_ARGB32);
            TrainerIcon ic;
            ic.size = size;
            for (int y = 0; y < size; ++y)
                ic.bgra.insert(ic.bgra.end(), sc.constScanLine(y), sc.constScanLine(y) + size * 4);
            cfg.icons.push_back(std::move(ic));
        }
    }
    const QString stub = platform_->currentData().toStringList().value(0);
    if (!QFileInfo::exists(stub)) {
        QMessageBox::warning(this, tr("Trainer"),
                             tr("Stub introuvable :\n%1\n\nCompilez la cible « trainer-stub » (et, sous Linux, le stub "
                                "Windows avec MinGW).")
                                 .arg(stub));
        return;
    }
    std::string err;
    const QString out = output_->text();
    if (!buildTrainer(QDir::toNativeSeparators(stub).toStdString(), QDir::toNativeSeparators(out).toStdString(), cfg, &err)) {
        QMessageBox::critical(this, tr("Trainer"), QString::fromStdString(err));
        return;
    }
    QMessageBox::information(
        this, tr("Trainer généré"),
        tr("Trainer créé :\n%1\n\n%2 cheat(s). Lancez-le puis démarrez le jeu.%3")
            .arg(out)
            .arg(cfg.cheats.size())
            .arg(out.endsWith(".exe") ? QString() : tr("\nSous Linux : sudo %1 (accès mémoire + raccourcis globaux).").arg(out)));
    accept();
}
