#include "accessibility.h"
#include "assistantsettings.h"
#include "decompilerprocess.h"
#include "i18n.hpp"
#include "luaengine.h"
#include "mainwindow.h"
#include "pluginloader.h"
#include "theme.h"

#include <QApplication>
#include <QCommandLineParser>
#include <QDir>
#include <QFile>
#include <QIcon>
#include <QFileInfo>
#include <QHash>
#include <QLibraryInfo>
#include <QLocale>
#include <QSettings>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTimer>
#include <QTranslator>

#include <cstdlib>
#include <cstring>
#include <memory>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#ifdef DOLLYDBG_UI_TESTS
int runUiAppearanceTest(QApplication& app, const QString& elfPath);
#endif

namespace {

// Les textes sources sont en français ; ce traducteur fournit l'anglais depuis la table du moteur
// (src/engine/i18n_en.inc), sans fichier .qm ni Qt Linguist.
class TableTranslator : public QTranslator {
public:
    using QTranslator::QTranslator;
    QString translate(const char*, const char* sourceText, const char*, int) const override
    {
        const char* en = sourceText ? cm::englishFor(sourceText) : nullptr;
        return en ? QString::fromUtf8(en) : QString();
    }
    bool isEmpty() const override { return false; }
};

// Libellés anglais des panneaux ancrables (Qt Advanced Docking System) quand l'interface est en français :
// infobulles et menus des onglets, lus aussi par les lecteurs d'écran.
class AdsFrench : public QTranslator {
public:
    using QTranslator::QTranslator;
    QString translate(const char* context, const char* sourceText, const char*, int) const override
    {
        // Contextes d'ADS (ads::CDockAreaTitleBar…) et QObject (QObject::tr d'ADS : textes anglais, sans
        // collision avec ceux du programme, écrits en français).
        if (!context || !sourceText || (std::strncmp(context, "ads::", 5) != 0 && std::strcmp(context, "QObject") != 0)) return {};
        static const QHash<QByteArray, QString> fr{
            {"Bottom", QStringLiteral("Bas")},
            {"Close", QStringLiteral("Fermer")},
            {"Close Active Tab", QStringLiteral("Fermer l'onglet actif")},
            {"Close Group", QStringLiteral("Fermer le groupe")},
            {"Close Other Groups", QStringLiteral("Fermer les autres groupes")},
            {"Close Others", QStringLiteral("Fermer les autres")},
            {"Close Tab", QStringLiteral("Fermer l'onglet")},
            {"Detach", QStringLiteral("Détacher")},
            {"Detach Group", QStringLiteral("Détacher le groupe")},
            {"Left", QStringLiteral("Gauche")},
            {"List All Tabs", QStringLiteral("Liste des onglets")},
            {"Minimize", QStringLiteral("Réduire")},
            {"Pin", QStringLiteral("Épingler")},
            {"Pin Active Tab (Press Ctrl to Pin Group)", QStringLiteral("Épingler l'onglet actif (Ctrl : tout le groupe)")},
            {"Pin Group", QStringLiteral("Épingler le groupe")},
            {"Pin Group To...", QStringLiteral("Épingler le groupe sur…")},
            {"Pin To...", QStringLiteral("Épingler sur…")},
            {"Right", QStringLiteral("Droite")},
            {"Show View", QStringLiteral("Afficher le panneau")},
            {"Top", QStringLiteral("Haut")},
            {"Unpin (Dock)", QStringLiteral("Détacher de la bordure (ancrer)")},
        };
        return fr.value(QByteArray(sourceText));
    }
    bool isEmpty() const override { return false; }
};

// Langue : --lang, sinon le réglage enregistré (Affichage › Langue), sinon celle du système.
cm::Lang pickLanguage(int argc, char** argv)
{
    QString want = QSettings().value(QStringLiteral("language"), QStringLiteral("auto")).toString();
    for (int i = 1; i < argc; ++i) {
        const QString a = QString::fromLocal8Bit(argv[i]);
        if (a == QLatin1String("--lang") && i + 1 < argc) want = QString::fromLocal8Bit(argv[i + 1]);
        else if (a.startsWith(QLatin1String("--lang="))) want = a.mid(7);
    }
    if (want == QLatin1String("fr")) return cm::Lang::French;
    if (want == QLatin1String("en")) return cm::Lang::English;
    return cm::systemLanguage();
}

// Le logiciel s'appelait Dollydebug : réglages et sessions repris une fois sous le nouveau nom.
void migrateOldName()
{
    for (auto loc : {QStandardPaths::GenericConfigLocation, QStandardPaths::GenericDataLocation}) {
        const QString base = QStandardPaths::writableLocation(loc);
        if (base.isEmpty()) continue;
        const QString oldDir = base + QStringLiteral("/Dollydebug"), newDir = base + QStringLiteral("/DollyDbg");
        if (!QFileInfo::exists(oldDir) || QFileInfo::exists(newDir)) continue;
        QDir().rename(oldDir, newDir);
        // Fichier de réglages renommé avec le dossier (Dollydebug.conf → DollyDbg.conf).
        QDir(newDir).rename(QStringLiteral("Dollydebug.conf"), QStringLiteral("DollyDbg.conf"));
    }
}

} // namespace

int main(int argc, char** argv)
{
    if (argc == 2 && std::strcmp(argv[1], kDecompilerEngineOption) == 0) return runDecompilerProcess();
    // Sans interface : la fenêtre est construite hors écran, les scripts pilotent tout et finissent par quit().
    bool headless = false, clean = false, selfTesting = false;
    for (int i = 1; i < argc; ++i) {
        headless = headless || std::strcmp(argv[i], "--headless") == 0;
        selfTesting = selfTesting || std::strcmp(argv[i], "--self-test") == 0;
        clean = clean || std::strcmp(argv[i], "--clean-settings") == 0;
    }
    if (!clean && !selfTesting) assistantSettings::loadSudoProfile();
    // Valeur d'origine gardée : elle est rendue après la création de l'application, pour que les programmes
    // lancés depuis DollyDbg (débogués, trainers, second DollyDbg) aient une fenêtre.
    const bool hadPlatform = qEnvironmentVariableIsSet("QT_QPA_PLATFORM");
    const QByteArray userPlatform = qgetenv("QT_QPA_PLATFORM");
    if (headless) qputenv("QT_QPA_PLATFORM", "offscreen");
    // Sans interface, les réglages de l'utilisateur sont lus (serveur et modèle de l'assistant…) mais ce que le
    // script change (journal, disposition, sessions avec leurs points d'arrêt) part dans un dossier temporaire.
    // --clean-settings : réglages vierges (ni disposition, ni journal, ni serveur ou clé de l'assistant, ni scripts
    // autorun ou greffons de l'utilisateur), dans un dossier temporaire supprimé à la fin.
    std::unique_ptr<QTemporaryDir> scratch;
    if (headless || clean) {
        scratch = std::make_unique<QTemporaryDir>(QDir::tempPath() + QStringLiteral("/dollydbg-settings-XXXXXX"));
        if (!scratch->isValid()) scratch.reset();
    }
    if (scratch) {
        const QString config = scratch->filePath(QStringLiteral("config"));
        QDir().mkpath(config + QStringLiteral("/DollyDbg"));
#ifndef Q_OS_WIN
        if (!clean) {
            const QByteArray xdg = qgetenv("XDG_CONFIG_HOME");
            const QString user = (xdg.isEmpty() ? QDir::homePath() + QStringLiteral("/.config") : QString::fromLocal8Bit(xdg)) + QStringLiteral("/DollyDbg/");
            QFile::copy(user + QStringLiteral("DollyDbg.conf"), config + QStringLiteral("/DollyDbg/DollyDbg.conf"));
            // Clés d'API de l'assistant (copie lisible par l'utilisateur seul, comme l'original).
            if (!assistantSettings::usingSudoProfile())
                QFile::copy(user + QStringLiteral("DollyDbg-keys.ini"), config + QStringLiteral("/DollyDbg/DollyDbg-keys.ini"));
        }
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, config);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, config);
        // Les scripts y trouvent aussi le dossier des sessions (…/config → …/sessions), comme avant.
        qputenv("XDG_CONFIG_HOME", config.toLocal8Bit());
#else
        // Windows : les réglages sont dans le registre ; seuls des réglages vierges peuvent être isolés.
        if (clean) {
            QSettings::setDefaultFormat(QSettings::IniFormat);
            QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, config);
        }
#endif
    }
    QApplication app(argc, argv);
    if (headless) {
        if (hadPlatform) qputenv("QT_QPA_PLATFORM", userPlatform);
        else qunsetenv("QT_QPA_PLATFORM");
    }
    app.setProperty("dollydbg.headless", headless);
    if (scratch) app.setProperty("dollydbg.sessionsDir", scratch->filePath(QStringLiteral("sessions")));
    if (clean && scratch) app.setProperty("dollydbg.dataDir", scratch->filePath(QStringLiteral("data")));
    QApplication::setApplicationName(QStringLiteral("DollyDbg"));
    QApplication::setOrganizationName(QStringLiteral("DollyDbg"));
    QApplication::setApplicationVersion(QStringLiteral(DOLLYDBG_VERSION));
    if (!scratch) migrateOldName();
    QApplication::setWindowIcon(QIcon(QStringLiteral(":/icons/dollydbg.svg")));
    QGuiApplication::setDesktopFileName(QStringLiteral("io.github.antidote1911.dollydbg")); // icône sous Wayland

    const cm::Lang lang = pickLanguage(argc, argv);
    cm::setLanguage(lang);
    TableTranslator english;
    AdsFrench adsFrench;
    QTranslator qtFrench;
    if (lang == cm::Lang::English) {
        QLocale::setDefault(QLocale(QLocale::English));
        app.installTranslator(&english);
    } else {
        // Boutons et dialogues standard de Qt (Annuler, sélecteur de fichiers…) en français aussi.
        QLocale::setDefault(QLocale(QLocale::French, QLocale::France));
        if (qtFrench.load(QStringLiteral("qtbase_fr"), QLibraryInfo::path(QLibraryInfo::TranslationsPath))) app.installTranslator(&qtFrench);
        app.installTranslator(&adsFrench);
    }

    QCommandLineParser cli;
    cli.setApplicationDescription(QString::fromUtf8(cm::T("DollyDbg — débogueur x86 / x64")));
    cli.addHelpOption();
    cli.addVersionOption();
    QCommandLineOption attach(QStringLiteral("attach"), QString::fromUtf8(cm::T("S'attache au processus <pid>.")), QStringLiteral("pid"));
    QCommandLineOption run(QStringLiteral("run"), QString::fromUtf8(cm::T("Lance <programme> sous le débogueur.")), QStringLiteral("programme"));
    QCommandLineOption table(QStringLiteral("table"), QString::fromUtf8(cm::T("Ouvre la table de triche <fichier> (.cmt ou .ct).")), QStringLiteral("fichier"));
    QCommandLineOption scriptOpt(QStringLiteral("script"), QString::fromUtf8(cm::T("Exécute le script Lua <fichier> au démarrage (option répétable).")),
                                 QStringLiteral("fichier"));
    QCommandLineOption langOpt(QStringLiteral("lang"), QString::fromUtf8(cm::T("Langue de l'interface : fr, en ou auto.")), QStringLiteral("fr|en|auto"));
    cli.addOption(attach);
    cli.addOption(run);
    cli.addOption(table);
    cli.addOption(scriptOpt);
    cli.addOption(langOpt);
    QCommandLineOption hexOpt(QStringLiteral("hex"), QString::fromUtf8(cm::T("Ouvre <fichier> dans l'éditeur hexa (option répétable).")), QStringLiteral("fichier"));
    cli.addOption(hexOpt);
    QCommandLineOption elfOpt(QStringLiteral("elf"), QString::fromUtf8(cm::T("Explore un ELF hors ligne.")), QStringLiteral("fichier"));
    cli.addOption(elfOpt);
    cli.addPositionalArgument(QStringLiteral("fichiers"), QString::fromUtf8(cm::T("Fichiers à ouvrir dans l'éditeur hexa.")));
    QCommandLineOption noPlugins(QStringLiteral("no-plugins"), QString::fromUtf8(cm::T("Ne charge aucun greffon.")));
    cli.addOption(noPlugins);
    QCommandLineOption selfTest(QStringLiteral("self-test"), QString::fromUtf8(cm::T("Construit l'interface et quitte après le test.")));
    cli.addOption(selfTest);
    QCommandLineOption headlessOpt(QStringLiteral("headless"),
                                   QString::fromUtf8(cm::T("Sans fenêtre : exécute les scripts (--script), écrit print() et le journal sur la sortie "
                                                           "standard ; le script termine par quit().")));
    cli.addOption(headlessOpt);
    QCommandLineOption cleanOpt(QStringLiteral("clean-settings"),
                                QString::fromUtf8(cm::T("Réglages vierges (disposition, journal, assistant, scripts autorun, greffons de "
                                                        "l'utilisateur), dans un dossier temporaire supprimé à la fin.")));
    cli.addOption(cleanOpt);
    QCommandLineOption aiUrlOpt(QStringLiteral("ai-url"), QString::fromUtf8(cm::T("Serveur de l'assistant (http://hôte:port, unix:/chemin…).")),
                                QStringLiteral("url"));
    cli.addOption(aiUrlOpt);
    QCommandLineOption aiModelOpt(QStringLiteral("ai-model"), QString::fromUtf8(cm::T("Modèle de l'assistant.")), QStringLiteral("nom"));
    cli.addOption(aiModelOpt);
    cli.process(app);
    // Serveur et modèle de l'assistant : enregistrés comme un choix fait dans le panneau (avec --headless ou
    // --clean-settings, dans les réglages temporaires seulement).
    if (cli.isSet(aiUrlOpt)) assistantSettings::setValue("url", cli.value(aiUrlOpt).trimmed());
    if (cli.isSet(aiModelOpt)) assistantSettings::setValue("model", cli.value(aiModelOpt).trimmed());

    plugins::setEnabled(!cli.isSet(noPlugins));
    accessibility::install(app);
#ifdef DOLLYDBG_UI_TESTS
    if (cli.isSet(selfTest)) return runUiAppearanceTest(app, cli.value(elfOpt));
#endif
    theme::apply(app);
    LuaEngine::setConsoleEcho(headless);
    MainWindow w;
    w.setHeadless(headless);
    w.show();
    if (cli.isSet(selfTest)) {
        // Smoke test : les conteneurs ADS flottants peuvent être détruits deux fois par certaines
        // plateformes virtuelles ; le test vérifie la construction et le chargement des greffons.
        QTimer::singleShot(0, [] { std::exit(0); });
        return app.exec();
    }
    // Après l'affichage : les panneaux ont leur taille quand le processus s'ouvre.
    QTimer::singleShot(0, &w, [&] {
        if (cli.isSet(attach)) w.attachTo(cli.value(attach).toUInt());
        else if (cli.isSet(run)) w.run(cli.value(run));
        if (cli.isSet(table)) w.openTable(cli.value(table));
        w.runStartupScripts(cli.values(scriptOpt));
        // Fichiers à éditer : la page Hexa s'ouvre sur le dernier.
        for (const QString& f : cli.values(hexOpt) + cli.positionalArguments()) w.openHexFile(f);
        for (const QString& f : cli.values(elfOpt)) w.openHexFile(f, true);
    });
    const int code = app.exec();
    if (headless) {
        // Sans interface, quit() a détaché le débogueur (session enregistrée) avant de rendre la main. Sortie sans
        // détruire la fenêtre hors écran (conteneurs flottants d'ADS, lent avec beaucoup de changements de page) ni
        // appeler les destructeurs statiques : std::exit les lançait pendant que des fils tournaient encore (requête
        // HTTP/2 de l'assistant, analyses), d'où des abandons « corrupted double-linked list » et l'assertion HPack de Qt.
        scratch.reset(); // réglages et sessions temporaires
        std::fflush(nullptr);
#ifdef _WIN32
        // _Exit y décharge encore les DLL après avoir tué les autres fils : un verrou tenu par l'un d'eux figeait la sortie.
        TerminateProcess(GetCurrentProcess(), static_cast<UINT>(code));
#endif
        std::_Exit(code);
    }
    return code;
}
