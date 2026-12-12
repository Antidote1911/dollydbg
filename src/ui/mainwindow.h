// Fenêtre principale : panneaux ancrables (Qt Advanced Docking System), pages en bas de l'écran comme
// dans Hydra64, barre du débogueur en haut.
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
class QAction;
class QButtonGroup;
class QLabel;
class Workspace;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

    enum Page { PageDebug, PageMemory, PageCheat, PageAnalysis, PageHex, PageCount };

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

protected:
    void closeEvent(QCloseEvent* e) override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void createDocks();
    void showPluginsDialog();
    void openGuide(const QString& fragment = {});
    void cycleDockFocus(int direction);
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
    void applyDefaultLayout(Page page);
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
    QButtonGroup* pageButtons_ = nullptr;
    Page page_ = PageDebug;
    bool pageShown_ = false;
    QByteArray pageStates_[PageCount];
    int layoutGeneration_ = 0;

    QAction *openAct_ = nullptr, *launchAct_ = nullptr, *attachAct_ = nullptr, *closeAct_ = nullptr;
    QAction* passSigAct_ = nullptr;
    QAction *runAct_ = nullptr, *pauseAct_ = nullptr, *stepIntoAct_ = nullptr, *stepOverAct_ = nullptr,
            *stepOutAct_ = nullptr, *runToAct_ = nullptr, *bpAct_ = nullptr, *traceAct_ = nullptr;
    QLabel* debugState_ = nullptr;
    QLabel* processLabel_ = nullptr;
    QString baseDockStyle_;
    QString tablePath_;
    bool tableModified_ = false;
    QPointer<PointerScanDialog> pointerDlg_;
    QHash<QString, bool> hexFocusVisibility_;
};
