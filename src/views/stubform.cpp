#include "stubform.h"

#include "trainer.hpp"
#include "upx.h"

#include <QCheckBox>
#include <QColorDialog>
#include <QComboBox>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QImage>
#include <QImageReader>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSettings>
#include <QTemporaryDir>

using namespace cm;

QString StubForm::shortPath(const QString& path)
{
    const QString home = QDir::homePath();
    if (path == home) return QStringLiteral("~");
    if (path.startsWith(home + "/")) return QStringLiteral("~") + path.mid(home.size());
    return path;
}

QString StubForm::fullPath(const QString& path)
{
    if (path == QStringLiteral("~")) return QDir::homePath();
    if (path.startsWith(QStringLiteral("~/"))) return QDir::homePath() + path.mid(1);
    return path;
}

QString StubForm::stubDirectory()
{
    const QString app = QCoreApplication::applicationDirPath();
    for (const QString& c : {app + "/stubs", app + "/../lib/dollydbg/stubs", app + "/../share/dollydbg/stubs", app + "/../stubs"})
        if (QDir(c).exists()) return QDir(c).absolutePath();
    return app + "/stubs";
}

StubForm::StubForm(const QString& caption, const QString& title, const QString& targetLabel, QWidget* target,
                   const QString& fallbackName, const QString& folder, QWidget* parent)
    : QWidget(parent), caption_(caption), fallbackName_(fallbackName), target_(target)
{
    auto* form = form_ = new QFormLayout(this);
    form->setContentsMargins(0, 0, 0, 0);
    title_ = new QLineEdit(title);
    about_ = new QPlainTextEdit;
    about_->setPlaceholderText(tr("Texte affiché dans la fenêtre (auteur, version…)"));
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
    form->addRow(targetLabel, target);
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
                               tr("Logo"));
    auto* iconRow = imageRow(icon_, tr("Facultatif : icône de la fenêtre et du .exe Windows (image carrée)"), tr("Icône"));
    accentBtn_ = new QPushButton;
    accentBtn_->setFixedWidth(120);
    updateAccentButton();
    form->addRow(tr("Musique :"), musicRow);
    form->addRow(tr("Logo :"), bannerRow);
    form->addRow(tr("Icône :"), iconRow);
    form->addRow(tr("Couleur d'accent :"), accentBtn_);
    form->addRow(tr("Plateforme cible :"), platform_);
    form->addRow(tr("Fichier de sortie :"), outRow);
    upx_ = new QCheckBox(tr("Compresser avec UPX"));
    upx_->setObjectName(QStringLiteral("upxCompress"));
    upx_->setToolTip(tr("Exécutable plus petit (souvent deux à trois fois). Sous Windows, des antivirus signalent "
                        "à tort les programmes compressés par UPX : à éviter pour un fichier à distribuer."));
    upx_->setChecked(QSettings().value(QStringLiteral("stub/upx"), false).toBool());
    connect(upx_, &QCheckBox::toggled, this, [](bool on) { QSettings().setValue(QStringLiteral("stub/upx"), on); });
    form->addRow(QString(), upx_);

    // Entrée valide le dialogue, pas le premier « Parcourir… ».
    for (auto* b : findChildren<QPushButton*>()) b->setAutoDefault(false);

    output_->setText(shortPath(folder + "/"));
    updateOutput();
    connect(platform_, &QComboBox::currentIndexChanged, this, &StubForm::updateOutput);
    connect(title_, &QLineEdit::editingFinished, this, &StubForm::updateOutput);
    connect(browse, &QPushButton::clicked, this, [this] {
        QString p = QFileDialog::getSaveFileName(this, tr("Enregistrer sous"), output());
        if (!p.isEmpty()) output_->setText(shortPath(p));
    });
    connect(browseMusic, &QPushButton::clicked, this, [this] {
        QString p = QFileDialog::getOpenFileName(this, tr("Musique"), music_->text(),
                                                 tr("Modules tracker (*.xm *.mod *.s3m);;Tous les fichiers (*)"));
        if (!p.isEmpty()) music_->setText(p);
    });
    connect(accentBtn_, &QPushButton::clicked, this, [this] {
        QColor c = QColorDialog::getColor(accent_, this, tr("Couleur d'accent"));
        if (c.isValid()) {
            accent_ = c;
            updateAccentButton();
        }
    });
}

void StubForm::setTitle(const QString& title)
{
    title_->setText(title);
    updateOutput();
}

void StubForm::setTargetLabel(const QString& label)
{
    if (auto* l = qobject_cast<QLabel*>(form_->labelForField(target_))) l->setText(label);
}

void StubForm::setWindows(bool windows) { platform_->setCurrentIndex(windows ? 1 : 0); }

QString StubForm::output() const { return fullPath(output_->text().trimmed()); }

void StubForm::updateOutput()
{
    const QString ext = platform_->currentData().toStringList().value(1);
    QString base = title_->text().trimmed();
    base.replace(QRegularExpression(QStringLiteral("[^A-Za-z0-9_\\-]+")), QStringLiteral("_"));
    if (base.isEmpty()) base = fallbackName_;
    const QString dirPath = output_->text().isEmpty() ? QDir::homePath() : QFileInfo(output()).absolutePath();
    output_->setText(shortPath(dirPath + "/" + base + ext));
}

void StubForm::updateAccentButton()
{
    accentBtn_->setText(accent_.name().toUpper());
    accentBtn_->setStyleSheet(QStringLiteral("background-color: %1; color: %2; font-weight: bold;")
                                  .arg(accent_.name(), accent_.lightness() > 140 ? "#000000" : "#ffffff"));
}

bool StubForm::fill(TrainerConfig& cfg)
{
    cfg.title = title_->text().trimmed().toStdString();
    cfg.about = about_->toPlainText().trimmed().toStdString();
    cfg.accent = static_cast<uint32_t>(accent_.rgb() & 0xFFFFFF);
    if (const QString musicPath = music_->text().trimmed(); !musicPath.isEmpty()) {
        QFile f(musicPath);
        if (!f.open(QIODevice::ReadOnly)) {
            QMessageBox::warning(this, caption_, tr("Impossible de lire la musique :\n%1").arg(musicPath));
            return false;
        }
        if (f.size() > static_cast<qint64>(kMaxTrainerMusic)) {
            QMessageBox::warning(this, caption_, tr("Module trop volumineux (32 Mo maximum)."));
            return false;
        }
        const QByteArray data = f.readAll();
        // Formats lus par le trainer : FastTracker 2 (.xm), Scream Tracker 3 (.s3m), ProTracker (.mod).
        const bool known = data.startsWith("Extended Module: ") || data.mid(44, 4) == "SCRM" ||
                           (data.size() > 1084 && QByteArrayList{"M.K.", "M!K!", "FLT4", "4CHN", "6CHN", "8CHN"}.contains(data.mid(1080, 4)));
        if (!known &&
            QMessageBox::question(this, caption_,
                                  tr("« %1 » ne ressemble pas à un module .xm, .s3m ou .mod : la musique risque de "
                                     "ne pas se jouer. Continuer ?")
                                      .arg(QFileInfo(musicPath).fileName())) != QMessageBox::Yes)
            return false;
        cfg.music.assign(data.begin(), data.end());
    }
    // Les images sont décodées et redimensionnées ici : le stub ne contient aucun décodeur.
    if (const QString path = banner_->text().trimmed(); !path.isEmpty()) {
        QImage img(path);
        if (img.isNull()) {
            QMessageBox::warning(this, caption_, tr("Impossible de lire le logo :\n%1").arg(path));
            return false;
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
            QMessageBox::warning(this, caption_, tr("Impossible de lire l'icône :\n%1").arg(path));
            return false;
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
    return true;
}

StubForm::~StubForm() = default;

std::string StubForm::stub()
{
    const QString path = platform_->currentData().toStringList().value(0);
    upxExe_.clear();
    upxNote_.clear();
    packed_.reset();
    if (QFileInfo::exists(path)) {
        if (!upx_->isChecked()) return QDir::toNativeSeparators(path).toStdString();
        upxExe_ = upx::ensure(this);
        if (upxExe_.isEmpty()) {
            upxNote_ = tr("UPX est introuvable : fichier non compressé.");
            return QDir::toNativeSeparators(path).toStdString();
        }
        if (platform_->currentData().toStringList().value(1) == QLatin1String(".exe")) return QDir::toNativeSeparators(path).toStdString();
        // ELF : UPX perd les données ajoutées après l'exécutable ; le stub est donc compressé avant.
        packed_ = std::make_unique<QTemporaryDir>();
        QString err;
        const QString packed = packed_->isValid() ? packed_->filePath(QStringLiteral("stub")) : QString();
        if (!packed.isEmpty() && upx::compress(upxExe_, path, packed, &err)) {
            upxNote_ = tr("Compressé avec UPX.");
            return QDir::toNativeSeparators(packed).toStdString();
        }
        upxNote_ = tr("Compression UPX impossible (%1) : fichier non compressé.").arg(err.isEmpty() ? packed_->errorString() : err);
        packed_.reset();
        upxExe_.clear();
        return QDir::toNativeSeparators(path).toStdString();
    }
    QMessageBox::warning(this, caption_,
                         tr("Stub introuvable :\n%1\n\nCompilez la cible « trainer-stub » (et, sous Linux, le stub "
                            "Windows avec MinGW).")
                             .arg(path));
    return {};
}

QString StubForm::finishCompression(const QString& out)
{
    packed_.reset();
    if (upxExe_.isEmpty() || !out.endsWith(QLatin1String(".exe"), Qt::CaseInsensitive)) return upxNote_;
    // PE : compressé après coup (UPX garde les données ajoutées), dans une copie qui ne remplace l'original
    // qu'une fois vérifiée.
    const QString packed = out + QStringLiteral(".upx-tmp");
    QString err;
    const qint64 before = QFileInfo(out).size();
    if (!upx::compress(upxExe_, out, packed, &err))
        return tr("Compression UPX impossible (%1) : fichier non compressé.").arg(err);
    const QString original = out + QStringLiteral(".orig-tmp");
    QFile::remove(original);
    if (!QFile::rename(out, original) || !QFile::rename(packed, out)) {
        if (!QFileInfo::exists(out)) QFile::rename(original, out);
        QFile::remove(packed);
        return tr("Compression UPX : impossible de remplacer le fichier, laissé non compressé.");
    }
    QFile::remove(original);
    return tr("Compressé avec UPX : %1 Ko au lieu de %2 Ko.").arg(QFileInfo(out).size() / 1024).arg(before / 1024);
}
