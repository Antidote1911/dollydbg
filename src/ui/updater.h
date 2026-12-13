#pragma once
// Mise à jour de la version Windows : la dernière release GitHub est comparée à la version en cours, et
// « Installer » télécharge le fichier qui convient, en vérifie l'empreinte SHA-256 puis :
//  - version installée par l'installateur (NSIS, resources/windows/dollydbg.nsi) : lance le nouvel installateur en
//    mode silencieux (/S /UPDATE) et se ferme ; l'installateur attend la fermeture, remplace et relance DollyDbg ;
//  - version portable (zip) : extrait l'archive et remplace les fichiers. Windows permet de renommer un exécutable
//    ou une DLL en cours d'utilisation : les fichiers remplacés sont renommés (suffixe OldSuffix) puis supprimés
//    au démarrage suivant.
// La logique (comparaison, lecture de la release, remplacement) est compilée partout pour être testée ;
// seule la version Windows s'en sert.

#include <QObject>
#include <QString>
#include <optional>

class QNetworkAccessManager;
class QWidget;

namespace updater {

inline constexpr char Repository[] = "Antidote1911/dollydbg";
inline constexpr char OldSuffix[] = ".dollydbg-old";

struct Asset {
    QString name, url;
    QString sha256; // empreinte donnée par GitHub (vide : absente)
    qint64 size = 0;
};

struct Release {
    QString version; // sans le « v » de l'étiquette
    QString pageUrl; // page de la release
    QString notes;   // texte de la release (Markdown)
    Asset zip;       // DollyDbg-vX.Y.Z-windows-x64.zip (version portable)
    Asset setup;     // DollyDbg-vX.Y.Z-windows-x64-setup.exe (installateur)
};

// Vrai si l'étiquette (« v0.6.0 » ou « 0.6.0 ») désigne une version plus récente que current.
bool isNewer(const QString& tag, const QString& current);
// Lit la réponse de l'API GitHub (releases/latest) : version et fichiers Windows.
std::optional<Release> parseRelease(const QByteArray& json, QString* error);
// Copie l'arborescence from dans to : chaque fichier existant est d'abord renommé (OldSuffix). En cas
// d'échec, tout est remis dans l'état d'origine.
bool replaceInstallation(const QString& from, const QString& to, QString* error);
// Supprime les fichiers remplacés lors d'une mise à jour précédente (ceux encore utilisés restent).
void removeReplacedFiles(const QString& dir);
// Dossier de travail des téléchargements (dans le dossier temporaire).
QString workDirectory();
// Vrai si DollyDbg tourne depuis le dossier où l'installateur l'a mis (clé HKCU\Software\DollyDbg).
bool installedBySetup();
// Télécharge un fichier de la release (fenêtre de progression annulable) et vérifie son empreinte.
std::optional<QString> download(const Release& release, const Asset& asset, QWidget* parent, QString* error);
// Extrait l'archive zip ; renvoie le dossier extrait qui contient le nouvel exécutable.
std::optional<QString> extract(const QString& zip, QWidget* parent, QString* error);
// Lance l'installateur en mode mise à jour (silencieux, relance DollyDbg à la fin).
bool runSetup(const QString& setup, QString* error);

// Interroge GitHub sur la dernière release.
class Checker : public QObject {
    Q_OBJECT
public:
    explicit Checker(QObject* parent = nullptr);
    void check();

signals:
    void available(const updater::Release& release);
    void upToDate(const QString& latest);
    void failed(const QString& error);

private:
    QNetworkAccessManager* net_;
    bool busy_ = false;
};

} // namespace updater
