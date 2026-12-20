// Fenêtre principale : panneaux ancrables (Qt Advanced Docking System), pages en bas de l'écran comme
// dans Hydra64, barre du débogueur en haut. Comme l'échiquier d'Hydra64, l'outil principal de chaque page
// (CPU, graphe…) occupe le centre, sans onglet : son contenu quitte son panneau, fermé sur cette page.
#pragma once

#include <QByteArray>
#include <QHash>
#include <QMainWindow>

namespace ads {
class CDockAreaWidget;
class CDockManager;
class CDockWidget;
} // namespace ads
#include "watcher.hpp"

#include <QPointer>

class PointerScanDialog;
namespace updater {
struct Release;
}
class QAction;
class QButtonGroup;
class QLabel;
class QMenuBar;
class QStackedWidget;
class TitleBar;
class Workspace;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

    enum Page { PageDebug, PageMemory, PageCheat, PageAnalysis, PageHex, PageLab, PageCount };

    // Ligne de commande : --attach <pid>, --run <programme>, --table <fichier>.
    void attachTo(uint32_t pid);
    void run(const QString& path);
    // Mode sans interface (--headless) : journal sur la sortie standard, aucun dialogue bloquant au lancement.
    void setHeadless(bool on);
    bool openTable(const QString& path);
    // Ouvre un fichier dans l'éditeur hexa (--hex).
    void openHexFile(const QString& path, bool exploreElf = false);
    // Scripts Lua de démarrage : ceux du dossier autorun, puis 'files' (--script).
    void runStartupScripts(const QStringList& files);
    // Contenu d'un outil, qu'il soit dans son panneau ou au centre de la page.
    QWidget* toolWidget(const QString& id) const { return contents_.value(id); }
    // Outil au centre de la page.
    static QString centerTool(Page page);
    // Menus, dans la barre de titre de DollyDbg (masque QMainWindow::menuBar, qui en créerait une autre).
    QMenuBar* menuBar() const { return menuBar_; }
    TitleBar* titleBar() const { return titleBar_; }

protected:
    void closeEvent(QCloseEvent* e) override;
    void changeEvent(QEvent* e) override;
    void showEvent(QShowEvent* e) override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void createDocks();
    void showPluginsDialog();
    void openGuide(const QString& fragment = {});
    // Mise à jour (version Windows) : manual = demandée par le menu (répond aussi « à jour » et les erreurs).
    void checkForUpdates(bool manual);
    void installUpdate(const updater::Release& release);
    void cycleDockFocus(int direction);
    void cycleDockTab(int direction);
    void showCommandPalette();
    void toggleHexFocus(bool enabled);
    void saveLayoutProfile();
    void loadLayoutProfile();
    void changeFontSize(int delta);
    void resetFontSize();
    void refreshAppearance();
    void createActions();
    QWidget* createPageBar();
    void setPage(Page page);
    void installLuaUi();
    void applyDefaultLayout(Page page);
    void placeCenter(Page page);
    void flushFloatingContainers();
    void updateActions();
    void showDock(const QString& id);
    ads::CDockWidget* dock(const QString& id) const { return docks_.value(id); }

    void chooseProcess();
    void launchProgram();
    void launchWithArguments(); // programme, arguments, entrée standard
    void toggleAttach();
    void startTrace();
    QAction* unpackedAct_ = nullptr; // « Exécuter jusqu'au programme décompressé » (Linux)
    // Ctrl+S : la table de triche, ou le fichier hexa quand le focus est dans l'éditeur hexa (jamais les deux).
    QAction *saveTableAct_ = nullptr, *saveHexAct_ = nullptr;
    void updateSaveShortcut(QWidget* focus);

    // Triche.
    void newTable();
    void loadTableDialog();
    bool saveTable(bool saveAs);
    bool maybeSave();
    void openPointerScan(uint64_t target);
    void openWatch(uint64_t address, int size, cm::WatchKind kind);
    void openStructure(const QString& expression);
    void openRegions();
    void generateTrainer();
    bool requireProcess();

    Workspace* ws_;
    bool headless_ = false;
    ads::CDockManager* dm_ = nullptr;
    QHash<QString, ads::CDockWidget*> docks_;
    QHash<QString, QWidget*> contents_;    // contenu de chaque outil
    ads::CDockWidget* center_ = nullptr;   // zone centrale, sans onglet
    QStackedWidget* centerStack_ = nullptr;
    QString centerTool_;                   // outil dont le contenu est au centre
    QButtonGroup* pageButtons_ = nullptr;
    Page page_ = PageDebug;
    bool pageShown_ = false;
    QByteArray pageStates_[PageCount];
    int layoutGeneration_ = 0;
    bool layoutPending_ = false; // proportions par défaut de la page pas encore posées

    QAction *openAct_ = nullptr, *launchAct_ = nullptr, *attachAct_ = nullptr, *closeAct_ = nullptr;
    QAction* passSigAct_ = nullptr;
    QAction *runAct_ = nullptr, *pauseAct_ = nullptr, *stepIntoAct_ = nullptr, *stepOverAct_ = nullptr,
            *stepOutAct_ = nullptr, *runToAct_ = nullptr, *bpAct_ = nullptr, *traceAct_ = nullptr;
    QAction *terminateAct_ = nullptr, *restartAct_ = nullptr;
    QAction *untilRetAct_ = nullptr, *untilBranchAct_ = nullptr, *userCodeAct_ = nullptr, *untilCondAct_ = nullptr, *nextLineAct_ = nullptr, *intoLineAct_ = nullptr;
    void runUntilConditionDialog();
    QLabel* debugState_ = nullptr;
    QLabel* processLabel_ = nullptr;
    QString baseDockStyle_;
    QString tablePath_;
    bool tableModified_ = false;
    QPointer<PointerScanDialog> pointerDlg_;
    QHash<QString, bool> hexFocusVisibility_;
    QMenuBar* menuBar_ = nullptr;
    TitleBar* titleBar_ = nullptr;
    bool edgesInstalled_ = false;
};
