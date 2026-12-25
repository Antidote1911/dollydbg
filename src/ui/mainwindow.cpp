#include "analysis.hpp"
#include "i18n.hpp"
#include "mainwindow.h"
#include "tabfit.h"

#include "cheattable.h"
#include "cheattools.h"
#include "consoletool.h"
#include "datatools.h"
#include "debugger.hpp"
#include "expression.hpp"
#include "pointerscandialog.h"
#include "trainerdialog.h"
#include "watchdialog.h"
#include "debuggerpanels.h"
#include "process.hpp"
#include "processdialog.h"
#include "learneddialog.h"
#include "signalsdialog.h"
#include "syscallsdialog.h"
#include "symbols.hpp"
#include "pdb.hpp"
#include "pluginloader.h"
#include "theme.h"
#include "titlebar.h"
#include "toolregistry.h"
#include "updater.h"
#include "luaengine.h"
#include "workspace.h"
#include "hexeditor.h"
#include "hextools.h"

#include <cstdio>
#include <DockAreaWidget.h>
#include <DockManager.h>
#include <DockSplitter.h>
#include <DockWidget.h>
#include <FloatingDockContainer.h>

#include <QActionGroup>
#include <QAbstractItemView>
#include <QApplication>
#include <QButtonGroup>
#include <QCloseEvent>
#include <QDialog>
#include <QDialogButtonBox>
#include <QKeyEvent>
#include <QDesktopServices>
#include <QDateTime>
#include <QDir>
#include <QFileDialog>
#include <QFormLayout>
#include <QFileInfo>
#include <QFile>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QProgressBar>
#include <QCheckBox>
#include <QLineEdit>
#include <QSpinBox>
#include <QListWidget>
#include <QMenuBar>
#include <QWindow>
#include <QMessageBox>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QSet>
#include <QSettings>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTimer>
#include <QToolBar>
#include <QToolButton>
#include <QUrl>
#include <QVector>
#include <QVBoxLayout>

using namespace cm;

namespace {
constexpr int LayoutVersion = 8; // format des dispositions enregistrées : l'incrémenter les efface toutes

// Tailles des zones partagées par le séparateur qui contient 'area' dans le sens donné.
void setSplitSizes(ads::CDockAreaWidget* area, Qt::Orientation o, const QList<int>& sizes)
{
    if (!area) return;
    for (QWidget* w = area->parentWidget(); w; w = w->parentWidget())
        if (auto* s = qobject_cast<QSplitter*>(w); s && s->orientation() == o) {
            // ADS garde parfois des zones vides cachées dans le séparateur : les tailles vont aux zones visibles.
            QList<int> all;
            int k = 0;
            for (int i = 0; i < s->count(); ++i) {
                const bool shown = !s->widget(i)->isHidden();
                all << (shown && k < sizes.size() ? sizes[k] : 0);
                k += shown;
            }
            if (k == sizes.size()) s->setSizes(all);
            return;
        }
}

// Le moteur joint déjà le conseil sur les droits à certaines erreurs : il n'est ajouté qu'une fois.
QString withPermissionHint(const QString& err)
{
    const QString hint = QString::fromStdString(cm::permissionHint());
    return hint.isEmpty() || err.contains(hint.trimmed()) ? err : err + QStringLiteral("\n\n") + hint;
}

QString pageKey(int page) { return QStringLiteral("layout/page%1").arg(page); }
} // namespace

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent), ws_(new Workspace(this))
{
    qApp->installEventFilter(this);
    setWindowTitle(QStringLiteral("DollyDbg"));
    setWindowIcon(theme::appIcon());
    resize(1500, 920);
    // Sans cadre du système : la barre de titre de DollyDbg porte les menus, le titre et les boutons (comme Imagine)
    setWindowFlag(Qt::FramelessWindowHint);
    menuBar_ = new QMenuBar;
    titleBar_ = new TitleBar(this, menuBar_);
    setMenuWidget(titleBar_);

    // Qt Advanced Docking System : configuration globale, avant le gestionnaire (comme Hydra64).
    using DM = ads::CDockManager;
    DM::setConfigFlags(DM::DefaultOpaqueConfig);
    DM::setConfigFlag(DM::DockAreaHasUndockButton, false);
    DM::setConfigFlag(DM::ActiveTabHasCloseButton, false);
    // Pas de DockAreaDynamicTabsMenuButtonVisibility : à certaines largeurs, le bouton du menu des onglets,
    // montré quand un titre est élidé puis caché quand il ne l'est plus, fait osciller la mise en page sans fin
    // (interface figée à 100 % du processeur).
    DM::setConfigFlag(DM::FloatingContainerHasWidgetTitle, true);
    DM::setConfigFlag(DM::FocusHighlighting, false);
    DM::setConfigFlag(DM::DockAreaHideDisabledButtons, true);
    // Sous X11, une fenêtre flottante déplacée par la barre du gestionnaire de fenêtres ne montre pas les
    // repères d'ancrage : la barre dessinée par ADS gère elle-même le déplacement.
    if (QGuiApplication::platformName() == QLatin1String("xcb")) DM::setConfigFlag(DM::FloatingContainerForceQWidgetTitleBar, true);
    DM::setAutoHideConfigFlags(DM::DefaultAutoHideConfig);
    dm_ = new DM(this);
    baseDockStyle_ = dm_->styleSheet();
    dm_->setStyleSheet(baseDockStyle_ + theme::dockStyleSheet());

    connect(dm_, &ads::CDockManager::dockAreaCreated, this, [](ads::CDockAreaWidget* area) { new TabFit(area); });
    createDocks();
    createActions();

    // Barre des pages sous toute la fenêtre (au-dessus de la barre d'état).
    auto* pageToolbar = new QToolBar(tr("Pages"));
    pageToolbar->setObjectName("pageBar");
    pageToolbar->setMovable(false);
    pageToolbar->setFloatable(false);
    pageToolbar->setContextMenuPolicy(Qt::PreventContextMenu);
    pageToolbar->setStyleSheet(QStringLiteral("QToolBar { padding: 0; border: none; }"));
    pageToolbar->addWidget(createPageBar());
    addToolBar(Qt::BottomToolBarArea, pageToolbar);

    statusBar()->setSizeGripEnabled(false);
    // Analyse en arrière-plan : indicateur permanent (les messages du journal passent par-dessus le texte).
    auto* analysisBox = new QWidget;
    analysisBox->setObjectName("AnalysisIndicator");
    auto* analysisLay = new QHBoxLayout(analysisBox);
    analysisLay->setContentsMargins(0, 0, 6, 0);
    analysisLay->setSpacing(6);
    auto* analysisText = new QLabel;
    analysisText->setObjectName("Dim");
    auto* analysisBar = new QProgressBar;
    analysisBar->setRange(0, 0);
    analysisBar->setTextVisible(false);
    analysisBar->setFixedSize(70, 8);
    analysisLay->addWidget(analysisText);
    analysisLay->addWidget(analysisBar);
    analysisBox->hide();
    statusBar()->addPermanentWidget(analysisBox);
    auto pending = std::make_shared<QStringList>();
    connect(ws_, &Workspace::analysisStarted, analysisBox, [analysisBox, analysisText, pending](const QString& m) {
        pending->removeAll(m);
        pending->append(m);
        analysisText->setText(tr("Analyse de %1…").arg(pending->join(QStringLiteral(", "))));
        analysisBox->show();
    });
    connect(ws_, &Workspace::analysisFinished, analysisBox, [this, analysisBox, analysisText, pending] {
        if (!ws_->analyzing()) {
            pending->clear();
            analysisBox->hide();
            return;
        }
        analysisText->setText(tr("Analyse en cours…"));
    });
    connect(ws_, &Workspace::processChanged, analysisBox, [this, analysisBox, pending] {
        if (ws_->analyzing()) return;
        pending->clear();
        analysisBox->hide();
    });
    processLabel_ = new QLabel;
    statusBar()->addPermanentWidget(processLabel_);

    connect(ws_, &Workspace::processChanged, this, &MainWindow::updateActions);
    connect(ws_, &Workspace::errorOccurred, this, [this](const QString& m) { QMessageBox::warning(this, QStringLiteral("DollyDbg"), m); });
    connect(ws_, &Workspace::entryAdded, this, [this] { showDock("cheattable"); });
    connect(ws_, &Workspace::watchRequested, this, &MainWindow::openWatch);
    connect(ws_, &Workspace::dissectRequested, this, &MainWindow::openStructure);
    connect(ws_, &Workspace::pointerScanRequested, this, &MainWindow::openPointerScan);
    connect(ws_->table(), &CheatTableModel::modified, this, [this] {
        tableModified_ = true;
        updateActions();
    });
    connect(ws_, &Workspace::debugStateChanged, this, &MainWindow::updateActions);
    connect(ws_, &Workspace::codeRequested, this, [this] { showDock("cpu"); });
    connect(ws_, &Workspace::dataRequested, this, [this] { showDock("hex"); });
    // Le modèle va sur la page Hexa : le panneau Modèles, puis la mémoire devant les fichiers.
    connect(ws_, &Workspace::templateRequested, this, [this] {
        showDock("templates");
        showDock("hex");
    });
    connect(ws_, &Workspace::resultsReady, this, [this] { showDock("results"); });
    connect(ws_, &Workspace::historyRequested, this, [this] { showDock("history"); });
    connect(ws_, &Workspace::graphRequested, this, [this] { showDock("graph"); });
    connect(ws_, &Workspace::labRequested, this, [this] { showDock("lab"); });
    connect(ws_, &Workspace::labBytesRequested, this, [this] { showDock("lab"); });
    connect(ws_, &Workspace::labChangeRequested, this, [this] { showDock("lab"); });
    connect(ws_, &Workspace::labStopRequested, this, [this] { showDock("lab"); });
    connect(ws_, &Workspace::toolRequested, this, &MainWindow::showDock);
    connect(ws_, &Workspace::openProcessRequested, this, &MainWindow::chooseProcess);
    connect(ws_, &Workspace::launchProgramRequested, this, &MainWindow::launchProgram);
    installLuaUi();
    connect(ws_, &Workspace::analysisStarted, this, [this](const QString& m) { statusBar()->showMessage(tr("Analyse de %1…").arg(m)); });
    connect(ws_, &Workspace::logMessage, this, [this](const QString& m) { statusBar()->showMessage(m.section(QStringLiteral("  "), 1), 6000); });
    connect(ws_, &Workspace::debugEvent, this, [this](const StopEvent& e) {
        if (e.reason == StopReason::Trace) {
            auto* dlg = new TraceDialog(ws_->process(), ws_->symbols(), ws_->debugger()->traceLog(), this);
            dlg->setAttribute(Qt::WA_DeleteOnClose);
            connect(dlg, &TraceDialog::showDisassembly, ws_, &Workspace::codeRequested);
            dlg->show();
        }
        if (e.reason == StopReason::Breakpoint || e.reason == StopReason::Step || e.reason == StopReason::Pause ||
            e.reason == StopReason::Signal || e.reason == StopReason::Syscall) {
            // Graphe affiché : il reste devant (il suit l'instruction courante), sinon le CPU est montré.
            QWidget* graph = toolWidget("graph");
            if (!(graph && graph->isVisible())) showDock("cpu");
            raise();
        }
    });

    // Dispositions enregistrées.
    QSettings s;
    restoreGeometry(s.value("window/geometry").toByteArray());
    if (s.value("layout/version").toInt() == LayoutVersion)
        for (int p = 0; p < PageCount; ++p) pageStates_[p] = s.value(pageKey(p)).toByteArray();
    const int page = std::clamp(s.value("layout/page", int(PageDebug)).toInt(), 0, PageCount - 1);
    pageButtons_->button(page)->setChecked(true);
    setPage(Page(page));
    updateActions();
    ws_->log(tr("DollyDbg prêt. Fichier › Ouvrir un processus (Ctrl+O) ou Lancer un programme (Ctrl+L)."));
}

void MainWindow::installLuaUi()
{
    auto& hooks = LuaEngine::uiHooks();
    // Capture : la fenêtre, ou le contenu d'un panneau (identifiant : cpu, registers, functions, assistant…).
    hooks.screenshot = [this](const QString& path, const QString& tool, QString* error) {
        QWidget* target = this;
        if (!tool.isEmpty()) {
            target = toolWidget(tool);
            if (!target) {
                *error = QStringLiteral("unknown panel '%1'").arg(tool);
                return false;
            }
            showDock(tool);
        }
        // Mises en page et repeints en attente (panneau qui vient d'être montré, liste remplie).
        for (int i = 0; i < 3; ++i) QCoreApplication::processEvents();
        const QImage image = target->grab().toImage();
        if (image.isNull() || image.width() < 2) {
            *error = QStringLiteral("nothing to capture (hidden panel?)");
            return false;
        }
        if (!image.save(path)) {
            *error = QStringLiteral("cannot write %1 (supported formats: png, jpg)").arg(path);
            return false;
        }
        return true;
    };
    hooks.setPage = [this](const QString& name) {
        static const QHash<QString, Page> pages{{"debug", PageDebug}, {"memory", PageMemory}, {"cheat", PageCheat},
                                                {"analysis", PageAnalysis}, {"hex", PageHex}, {"lab", PageLab}};
        const auto it = pages.find(name.toLower());
        if (it == pages.end()) return false;
        setPage(*it);
        return true;
    };
    hooks.resize = [this](int width, int height) { resize(std::max(640, width), std::max(400, height)); };
    // Champ de filtre d'un panneau (nommé « filter » : Fonctions, Chaînes, Résultats).
    hooks.filter = [this](const QString& tool, const QString& text) {
        QWidget* content = toolWidget(tool);
        auto* field = content ? content->findChild<QLineEdit*>(QStringLiteral("filter")) : nullptr;
        if (!field) return false;
        showDock(tool);
        field->setText(text);
        return true;
    };
}

MainWindow::~MainWindow()
{
    LuaEngine::uiHooks() = {};
    qApp->removeEventFilter(this);
    // Les panneaux sont détruits après la fenêtre et l'annoncent : plus rien de la fenêtre ne doit être appelé.
    if (auto* manager = findChild<ads::CDockManager*>()) {
        for (ads::CDockWidget* d : manager->dockWidgetsMap()) disconnect(d, nullptr, this, nullptr);
        // Les panneaux tiennent une référence sur l'espace de travail (LuaEngine s'y désinscrit
        // à sa destruction) : ils doivent disparaître avant lui, qui est un enfant créé plus tôt.
        delete manager;
    }
}

void MainWindow::createDocks()
{
    tools::registerBuiltins();
    plugins::loadAll();
    for (const ToolInfo& t : tools::all()) {
        QWidget* content = t.create(*ws_);
        content->setAttribute(Qt::WA_StyledBackground);
        content->setMinimumSize(std::max(content->minimumWidth(), 180), std::max(content->minimumHeight(), 90));
        auto* d = new ads::CDockWidget(dm_, t.title.toUpper());
        d->setObjectName(t.id);
        d->setIcon(theme::icon(t.icon));
        d->setTabToolTip(t.title); // onglet réduit à son icône (TabFit)
        d->setWidget(content, ads::CDockWidget::ForceNoScrollArea);
        if (content->accessibleName().isEmpty()) content->setAccessibleName(t.title);
        d->setMinimumSizeHintMode(ads::CDockWidget::MinimumSizeHintFromContentMinimumSize);
        docks_.insert(t.id, d);
        contents_.insert(t.id, content);
        // Panneau de l'outil du centre : il reste fermé (son contenu est au centre). Rouvert par le menu
        // Affichage ou une disposition chargée, il est refermé.
        connect(d, &ads::CDockWidget::viewToggled, this, [this, id = t.id](bool open) {
            if (!open || id != centerTool_) return;
            QTimer::singleShot(0, this, [this, id] {
                if (ads::CDockWidget* panel = dock(id); panel && id == centerTool_ && !panel->isClosed()) panel->toggleView(false);
            });
        });
    }
    // Centre de la page, comme l'échiquier d'Hydra64 : pas d'onglet, rien ne s'y ancre en onglet. Il doit être
    // posé avant tout autre panneau.
    center_ = new ads::CDockWidget(dm_, tr("Centre"));
    center_->setObjectName(QStringLiteral("center"));
    centerStack_ = new QStackedWidget;
    centerStack_->setMinimumSize(320, 200);
    center_->setWidget(centerStack_, ads::CDockWidget::ForceNoScrollArea);
    center_->setMinimumSizeHintMode(ads::CDockWidget::MinimumSizeHintFromContentMinimumSize);
    center_->setFeature(ads::CDockWidget::NoTab, true);
    dm_->setCentralWidget(center_)->setAllowedAreas(ads::DockWidgetArea::OuterDockAreas);
    // ADS ne restaure que les panneaux déjà ajoutés : une disposition est posée avant tout restoreState().
    placeCenter(PageDebug);
    applyDefaultLayout(PageDebug);
}

QString MainWindow::centerTool(Page page)
{
    switch (page) {
    case PageDebug: return QStringLiteral("cpu");
    case PageMemory: return QStringLiteral("hex");
    case PageCheat: return QStringLiteral("scanner");
    case PageAnalysis: return QStringLiteral("graph");
    case PageHex: return QStringLiteral("hexfiles");
    case PageLab: return QStringLiteral("lab");
    default: return QStringLiteral("cpu");
    }
}

void MainWindow::placeCenter(Page page)
{
    const QString id = centerTool(page);
    if (id == centerTool_ || !dock(id)) return;
    // L'outil qui quittait le centre retrouve son panneau.
    if (QWidget* old = contents_.value(centerTool_)) {
        centerStack_->removeWidget(old);
        dock(centerTool_)->setWidget(old, ads::CDockWidget::ForceNoScrollArea);
        old->show(); // retiré de la pile centrale, il y était peut-être caché
    }
    centerTool_ = id;
    QWidget* content = contents_.value(id);
    dock(id)->takeWidget();
    dock(id)->toggleView(false);
    centerStack_->addWidget(content);
    centerStack_->setCurrentWidget(content);
    content->show();
    center_->setWindowTitle(dock(id)->windowTitle());
}

void MainWindow::createActions()
{
    auto* fileMenu = menuBar()->addMenu(tr("&Fichier"));
    openAct_ = fileMenu->addAction(theme::icon("process"), tr("Ouvrir un processus…"), QKeySequence(tr("Ctrl+O")), this, &MainWindow::chooseProcess);
    launchAct_ = fileMenu->addAction(theme::icon("launch"), tr("Lancer un programme…"), QKeySequence(tr("Ctrl+L")), this, &MainWindow::launchProgram);
    fileMenu->addAction(tr("Lancer avec des arguments…"), QKeySequence(tr("Ctrl+Shift+L")), this, &MainWindow::launchWithArguments);
    launchAct_->setToolTip(tr("Démarre un programme sous le débogueur, arrêté à son point d'entrée."));
    closeAct_ = fileMenu->addAction(theme::icon("close"), tr("Fermer le processus"), this, [this] { ws_->closeProcess(); });
    closeAct_->setStatusTip(tr("Enregistre la session et la ferme. Programme lancé ici : il est terminé ; "
                               "processus auquel le débogueur s'est attaché : il continue sans débogueur."));
    closeAct_->setToolTip(closeAct_->statusTip());
    fileMenu->addSeparator();
    fileMenu->addAction(theme::icon("file"), tr("Explorer un ELF hors ligne…"), this, [this] {
        const auto path = QFileDialog::getOpenFileName(this, tr("Explorer un ELF hors ligne"), QSettings().value("hex/lastDir").toString());
        if (path.isEmpty()) return;
        QSettings().setValue("hex/lastDir", QFileInfo(path).absolutePath());
        openHexFile(path, true);
    });
    fileMenu->addAction(theme::icon("file"), tr("Ouvrir dans l'éditeur hexa…"), QKeySequence(tr("Ctrl+Shift+H")), this, [this] {
        const QStringList paths = QFileDialog::getOpenFileNames(this, tr("Ouvrir dans l'éditeur hexa"), QSettings().value("hex/lastDir").toString());
        for (const QString& p : paths) openHexFile(p);
        if (!paths.isEmpty()) QSettings().setValue("hex/lastDir", QFileInfo(paths.first()).absolutePath());
    });
    fileMenu->addAction(theme::icon("new"), tr("Nouveau document hexa"), this, [this] { HexHub::of(*ws_)->newDocument({}, {}); });
    fileMenu->addSeparator();
    fileMenu->addAction(tr("Quitter"), QKeySequence::Quit, this, &QWidget::close);

    auto* dbgMenu = menuBar()->addMenu(tr("&Débogage"));
    attachAct_ = dbgMenu->addAction(theme::icon("bug"), tr("Attacher le débogueur"), QKeySequence(tr("Ctrl+D")), this, &MainWindow::toggleAttach);
    dbgMenu->addSeparator();
    auto* executionMenu = dbgMenu->addMenu(tr("Exécution"));
    auto* steppingMenu = dbgMenu->addMenu(tr("Pas à pas"));
    auto* breakpointMenu = dbgMenu->addMenu(tr("Points d'arrêt"));
    if (dock("calltrace")) {
        auto* calls = dbgMenu->addAction(theme::icon("trace"), tr("Traceur d'appels"), QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_T),
                                         this, [this] { showDock("calltrace"); });
        calls->setObjectName("openCallTrace");
        calls->setStatusTip(tr("Choisir les fonctions dont les appels seront enregistrés."));
    }
    auto add = [&](QMenu* menu, const char* ic, const QString& text, const QKeySequence& key, const QString& tip, auto fn) {
        auto* a = menu->addAction(theme::icon(ic), text, this, fn);
        a->setShortcut(key);
        a->setShortcutContext(Qt::WindowShortcut);
        a->setToolTip(QStringLiteral("%1 (%2)\n%3").arg(text, key.toString(QKeySequence::NativeText), tip));
        return a;
    };
    runAct_ = add(executionMenu, "run", tr("Continuer"), QKeySequence(Qt::Key_F9), tr("Reprend l'exécution jusqu'au prochain point d'arrêt."), [this] {
        ws_->debugger()->resume();
        updateActions();
    });
    passSigAct_ = add(executionMenu, "run", tr("Continuer sans le signal"), QKeySequence(Qt::SHIFT | Qt::Key_F9),
                      tr("Arrêté sur un signal ou une exception : reprend sans le transmettre au programme."), [this] {
                          ws_->debugger()->discardSignal();
                          ws_->debugger()->resume();
                          updateActions();
                      });
    pauseAct_ = add(executionMenu, "pause", tr("Pause"), QKeySequence(Qt::Key_F12), tr("Arrête tous les threads."), [this] { ws_->debugger()->pause(); });
    executionMenu->addSeparator();
    restartAct_ = add(executionMenu, "restart", tr("Relancer"), QKeySequence(Qt::CTRL | Qt::Key_F2),
                      tr("Termine le programme et le relance avec les mêmes arguments ; il s'arrête à son point d'entrée, "
                         "la session (points d'arrêt, patchs, notes) est rechargée."),
                      [this] {
                          QString err;
                          if (!ws_->restart(&err)) QMessageBox::warning(this, tr("Relancer"), err);
                          updateActions();
                      });
    terminateAct_ = add(executionMenu, "stop", tr("Terminer le programme"), QKeySequence(Qt::ALT | Qt::Key_F2),
                        tr("Tue le programme ; la session est enregistrée."), [this] {
                            ws_->terminateProgram();
                            updateActions();
                        });
    stepIntoAct_ = add(steppingMenu, "stepInto", tr("Pas à pas détaillé"), QKeySequence(Qt::Key_F7), tr("Exécute une instruction, en entrant dans les call."), [this] {
        ws_->debugger()->stepInto();
        updateActions();
    });
    stepOverAct_ = add(steppingMenu, "stepOver", tr("Pas à pas principal"), QKeySequence(Qt::Key_F8), tr("Exécute une instruction ; un call est exécuté en entier."), [this] {
        ws_->debugger()->stepOver();
        updateActions();
    });
    stepOutAct_ = add(steppingMenu, "stepOut", tr("Pas à pas sortant"), QKeySequence(Qt::SHIFT | Qt::Key_F8), tr("Continue jusqu'au retour de la fonction en cours."), [this] {
        ws_->debugger()->stepOut();
        updateActions();
    });
    auto line = [this](bool into) {
        QString err;
        if (!ws_->stopped()) return;
        if (!ws_->stepLine(into, &err)) statusBar()->showMessage(err, 10000);
        updateActions();
    };
    nextLineAct_ = add(steppingMenu, "stepOver", tr("Ligne de source suivante"), QKeySequence(Qt::Key_F10),
                       tr("Continue jusqu'à la ligne suivante du code source ; les fonctions appelées sont exécutées en entier."), [line] { line(false); });
    intoLineAct_ = add(steppingMenu, "stepInto", tr("Entrer dans la ligne de source"), QKeySequence(Qt::Key_F11),
                       tr("Continue jusqu'à la ligne suivante, en entrant dans les fonctions appelées qui ont un code source."), [line] { line(true); });
    nextLineAct_->setObjectName(QStringLiteral("nextLine"));
    intoLineAct_->setObjectName(QStringLiteral("intoLine"));
    runToAct_ = add(steppingMenu, "runToCursor", tr("Exécuter jusqu'au curseur"), QKeySequence(Qt::Key_F4), tr("Continue jusqu'à l'instruction sélectionnée dans le CPU."), [this] {
        if (ws_->stopped()) ws_->debugger()->runTo(ws_->codeCursor());
        updateActions();
    });
    steppingMenu->addSeparator();
    untilRetAct_ = add(steppingMenu, "stepOut", tr("Exécuter jusqu'au ret"), QKeySequence(Qt::CTRL | Qt::Key_F9),
                       tr("Continue (les call en entier) et s'arrête sur le ret de la fonction en cours, avant qu'il ne "
                          "s'exécute : la valeur de retour (rax) est encore modifiable."),
                       [this] {
                           if (ws_->stopped()) ws_->debugger()->runUntilReturn();
                           updateActions();
                       });
    untilBranchAct_ = add(steppingMenu, "stepOver", tr("Exécuter jusqu'au prochain saut"), QKeySequence(Qt::CTRL | Qt::Key_F8),
                          tr("Continue (les call en entier) et s'arrête sur le prochain jmp, saut conditionnel ou ret, "
                             "avant qu'il ne s'exécute : on voit s'il va sauter."),
                          [this] {
                              if (ws_->stopped()) ws_->debugger()->runUntilBranch();
                              updateActions();
                          });
    userCodeAct_ = add(steppingMenu, "run", tr("Exécuter jusqu'au code du programme"), QKeySequence(Qt::ALT | Qt::Key_F9),
                       tr("Arrêté dans une bibliothèque (libc, DLL de Wine) : continue jusqu'au retour dans le module principal."),
                       [this] {
                           QString err;
                           if (!ws_->runToUserCode(&err)) QMessageBox::information(this, tr("Exécuter jusqu'au code du programme"), err);
                           updateActions();
                       });
    untilCondAct_ = add(steppingMenu, "trace", tr("Exécuter jusqu'à une condition…"), QKeySequence(Qt::SHIFT | Qt::Key_F4),
                        tr("Avance instruction par instruction jusqu'à ce qu'une condition soit vraie (rax == 5, "
                           "[rbp-0x14] == 1, rip == 0x401234). Plus lent qu'un point d'arrêt."),
                        [this] { runUntilConditionDialog(); });
    bpAct_ = add(breakpointMenu, "breakpoint", tr("Point d'arrêt"), QKeySequence(Qt::Key_F5), tr("Pose ou retire un point d'arrêt sur l'instruction sélectionnée."),
                 [this] { ws_->toggleBreakpoint(ws_->codeCursor()); });
    traceAct_ = add(breakpointMenu, "trace", tr("Tracer…"), QKeySequence(), tr("Exécute N instructions pas à pas en enregistrant les registres de chacune."),
                    &MainWindow::startTrace);
#ifndef _WIN32
    unpackedAct_ = steppingMenu->addAction(tr("Exécuter jusqu'au programme décompressé"));
    unpackedAct_->setStatusTip(tr("Programme compressé (UPX…) : continue et s'arrête au point d'entrée du programme d'origine, une fois décompressé en mémoire."));
    unpackedAct_->setToolTip(unpackedAct_->statusTip());
    connect(unpackedAct_, &QAction::triggered, this, [this] {
        if (ws_->stopped()) ws_->debugger()->runToUnpacked();
    });
#endif
    dbgMenu->addSeparator();
#ifdef _WIN32
    const QString sigTitle = tr("Exceptions…");
#else
    const QString sigTitle = tr("Signaux…");
#endif
    dbgMenu->addAction(theme::icon("signal"), sigTitle, this, [this] {
        SignalsDialog dlg(this);
        if (dlg.exec() == QDialog::Accepted) ws_->applySignalPolicies();
    });
    auto* stealth = dbgMenu->addAction(tr("Cacher le débogueur"));
    stealth->setCheckable(true);
    stealth->setChecked(ws_->stealth());
#ifdef _WIN32
    stealth->setStatusTip(tr("Mode furtif : IsDebuggerPresent, CheckRemoteDebuggerPresent et NtQueryInformationProcess répondent comme sans débogueur."));
#else
    stealth->setStatusTip(tr("Mode furtif : ptrace(PTRACE_TRACEME) réussit et TracerPid vaut 0 pour le programme débogué."));
#endif
    stealth->setToolTip(stealth->statusTip());
    connect(stealth, &QAction::toggled, this, [this](bool on) { ws_->setStealth(on); });
#ifndef _WIN32
    auto* hideTime = dbgMenu->addAction(tr("Cacher le temps passé à l'arrêt"));
    hideTime->setCheckable(true);
    hideTime->setChecked(ws_->hideTime());
    hideTime->setStatusTip(tr("Au prochain lancement d'un programme : le temps passé à l'arrêt, en pas à pas et en trace est retranché "
                              "de ses horloges (clock_gettime, rdtsc). Ses appels à l'horloge sont plus lents."));
    hideTime->setToolTip(hideTime->statusTip());
    connect(hideTime, &QAction::toggled, this, [this](bool on) { ws_->setHideTime(on); });
    auto* hwBp = dbgMenu->addAction(tr("Points d'arrêt matériels par défaut"));
    hwBp->setCheckable(true);
    hwBp->setChecked(ws_->hardwareBreakpointsByDefault());
    hwBp->setStatusTip(tr("F5 et le clic dans la marge posent un point d'arrêt matériel (registres de débogage) au lieu d'un int3 : "
                          "le code n'est pas modifié, un programme qui vérifie son code ne le voit pas. Quatre au plus, int3 ensuite."));
    hwBp->setToolTip(hwBp->statusTip());
    connect(hwBp, &QAction::toggled, this, [this](bool on) { ws_->setHardwareBreakpointsByDefault(on); });
    auto* sysAct = dbgMenu->addAction(tr("Appels système…"));
    sysAct->setStatusTip(tr("Arrêter le programme ou écrire au journal quand il fait certains appels système (open, ptrace, mprotect…)."));
    sysAct->setToolTip(sysAct->statusTip());
    connect(sysAct, &QAction::triggered, this, [this] {
        SyscallsDialog dlg(ws_->syscallCatches(), this);
        if (dlg.exec() == QDialog::Accepted) ws_->setSyscallCatches(dlg.catches());
    });
#endif

    auto* anMenu = menuBar()->addMenu(tr("A&nalyse"));
    anMenu->addAction(theme::icon("analyze"), tr("Analyser le module du CPU"), QKeySequence(tr("Ctrl+Shift+A")), this, [this] {
        if (!requireProcess()) return;
        ws_->analyze(ws_->codeCursor() ? ws_->codeCursor() : ws_->defaultCodeAddress());
    });
#ifndef _WIN32
    anMenu->addAction(theme::icon("save"), tr("Enregistrer le module du CPU en ELF…"), this, [this] {
        if (!requireProcess()) return;
        const uint64_t at = ws_->codeCursor() ? ws_->codeCursor() : ws_->defaultCodeAddress();
        const auto mod = ws_->process().moduleAt(at);
        if (!mod) return;
        const QString name = QString::fromStdString(mod->name);
        const QString path = QFileDialog::getSaveFileName(this, tr("Enregistrer le module en ELF"),
                                                          QSettings().value("lastDumpDir").toString() + "/" + name + ".elf");
        if (path.isEmpty()) return;
        QSettings().setValue("lastDumpDir", QFileInfo(path).absolutePath());
        std::string err;
        const uint64_t n = cm::dumpElfImage(ws_->process(), *mod, path.toStdString(), &err);
        ws_->log(n ? tr("Module %1 enregistré en ELF : %2 (%3 octets)").arg(name, QDir::toNativeSeparators(path)).arg(n)
                   : tr("Enregistrement de %1 impossible : %2").arg(name, QString::fromStdString(err)));
    });
#endif
    anMenu->addAction(theme::icon("refresh"), tr("Réanalyser (code modifié, module rechargé)"), this, [this] {
        if (!requireProcess()) return;
        ws_->analyze(ws_->codeCursor() ? ws_->codeCursor() : ws_->defaultCodeAddress(), true);
    });
    anMenu->addSeparator();
    anMenu->addAction(theme::icon("function"), tr("Fonctions"), QKeySequence(tr("Ctrl+Shift+F")), this, [this] { showDock("functions"); });
    anMenu->addAction(theme::icon("graph"), tr("Graphe de la fonction"), QKeySequence(tr("Ctrl+Shift+G")), this, [this] {
        if (ws_->isOpen() && ws_->codeCursor()) emit ws_->graphRequested(ws_->codeCursor());
        else showDock("graph");
    });
    anMenu->addAction(theme::icon("callstack"), tr("Arbre des appels"), this, [this] {
        emit ws_->callTreeRequested(ws_->codeCursor() ? ws_->codeCursor() : ws_->defaultCodeAddress());
    });
    auto* decompile = anMenu->addAction(theme::icon("decompiler"), tr("Décompiler la fonction"), QKeySequence(Qt::Key_F6), this, [this] { showDock("decompiler"); });
    decompile->setStatusTip(tr("La fonction montrée par le CPU, traduite en C ; les deux vues se suivent."));
    decompile->setToolTip(decompile->statusTip());
    anMenu->addAction(theme::icon("string"), tr("Chaînes"), this, [this] { showDock("strings"); });
    anMenu->addAction(theme::icon("struct"), tr("Classes (C++, Delphi)"), this, [this] { showDock("classes"); });
#ifdef Q_OS_LINUX
    anMenu->addAction(theme::icon("analysis"), tr("Étude Ghidra"), this, [this] { showDock("programstudy"); });
#endif
    anMenu->addAction(theme::icon("library"), tr("Imports et exports"), this, [this] { showDock("imports"); });
    anMenu->addAction(theme::icon("file"), tr("Code source"), this, [this] { showDock("source"); })
        ->setStatusTip(tr("Les fichiers source du programme, s'il a des informations de débogage ; suit l'instruction courante"));
    anMenu->addAction(theme::icon("string"), tr("Textes cachés (chiffrés dans le programme)"), this, [this] {
        if (!requireProcess()) return;
        const uint64_t a = ws_->codeCursor() ? ws_->codeCursor() : ws_->defaultCodeAddress();
        statusBar()->showMessage(ws_->findHiddenTexts(a, 0) ? tr("Recherche en cours ; la liste s'affichera dans Résultats.")
                                                            : tr("Module non analysé, ou recherche déjà en cours."), 6000);
    })->setStatusTip(tr("Simule les fonctions du programme pour lister les textes qu'elles déchiffrent ; le programme n'avance pas"));
    anMenu->addAction(theme::icon("results"), tr("Résultats"), this, [this] { showDock("results"); });
    auto* constants = anMenu->addAction(theme::icon("search"), tr("Constantes connues"), this, [this] {
        if (!requireProcess()) return;
        const auto an = ws_->analysis(ws_->codeCursor() ? ws_->codeCursor() : ws_->defaultCodeAddress());
        if (!an) {
            statusBar()->showMessage(tr("Module non analysé : Analyse › Analyser le module du CPU."), 6000);
            return;
        }
        QList<Workspace::ResultRow> rows;
        for (const KnownConstant& c : an->constants)
            rows.push_back({c.address, (c.data ? tr("table") + QStringLiteral(" — ") : QString()) + QString::fromUtf8(T(c.name.c_str()))});
        ws_->showResults(tr("Constantes connues de %1").arg(QString::fromStdString(an->module.name)), rows);
    });
    constants->setStatusTip(tr("Constantes d'algorithmes reconnus dans le module : FNV-1a, djb2, CRC32, TEA, MD5, SHA, AES, générateurs aléatoires…"));
    constants->setToolTip(constants->statusTip());
    auto* tables = anMenu->addAction(theme::icon("search"), tr("Tables de données"), this, [this] {
        if (!requireProcess()) return;
        const auto an = ws_->analysis(ws_->codeCursor() ? ws_->codeCursor() : ws_->defaultCodeAddress());
        if (!an) {
            statusBar()->showMessage(tr("Module non analysé : Analyse › Analyser le module du CPU."), 6000);
            return;
        }
        QList<Workspace::ResultRow> rows;
        for (const DataTable& t : an->dataTables) {
            const AnalyzedFunction* f = t.users.empty() ? nullptr : an->functionAt(t.users.front());
            rows.push_back({t.address, tr("%1 × %2 o, indexée par %n instruction(s)%3", nullptr, static_cast<int>(t.users.size()))
                                           .arg(t.count)
                                           .arg(t.elementSize)
                                           .arg(f ? tr(" (%1)").arg(QString::fromStdString(f->displayName())) : QString())});
        }
        ws_->showResults(tr("Tables de données de %1").arg(QString::fromStdString(an->module.name)), rows);
    });
    tables->setStatusTip(tr("Tableaux indexés par le code : bytecode d'une machine virtuelle, tables de clés ou de substitution…"));
    tables->setToolTip(tables->statusTip());
    anMenu->addSeparator();
    auto* gotoSymbol = anMenu->addAction(theme::icon("search"), tr("Aller au symbole ou à l'adresse…"), this, [this] {
        if (!requireProcess()) return;
        bool ok = false;
        QSettings settings;
        QStringList history = settings.value(QStringLiteral("navigation/addressHistory")).toStringList();
        QStringList choices = history;
        QSet<QString> known;
        for (const QString& item : choices) known.insert(item);
        for (const auto& module : ws_->process().modules()) {
            for (const auto& symbol : ws_->symbols()->moduleFunctions(module.base)) {
                for (const std::string& name : {symbol.name, symbol.shortName}) {
                    const QString qname = QString::fromStdString(name);
                    if (!qname.isEmpty() && !known.contains(qname)) {
                        known.insert(qname);
                        choices << qname;
                    }
                }
            }
        }
        const QString expression = QInputDialog::getItem(this, tr("Aller à"), tr("Adresse, symbole ou expression :"), choices,
                                                         choices.isEmpty() ? -1 : 0, true, &ok);
        if (!ok || expression.trimmed().isEmpty()) return;
        const QString normalized = expression.trimmed();
        history.removeAll(normalized);
        history.prepend(normalized);
        while (history.size() > 20) history.removeLast();
        settings.setValue(QStringLiteral("navigation/addressHistory"), history);
        std::string error;
        const auto address = evaluateAddress(&ws_->process(), normalized.toStdString(), &error);
        if (!address) {
            const QString message = error.empty() ? tr("Adresse ou symbole introuvable.") : QString::fromStdString(error);
            QMessageBox::warning(this, tr("Aller à"), message);
            return;
        }
        emit ws_->codeRequested(*address);
    });
    gotoSymbol->setShortcut(QKeySequence(Qt::CTRL | Qt::ALT | Qt::Key_G));
    gotoSymbol->setShortcutContext(Qt::WindowShortcut);
    anMenu->addAction(theme::icon("library"), tr("Noms appris…"), this, [this] {
        LearnedDialog(*ws_, ws_->codeCursor() ? ws_->codeCursor() : ws_->isOpen() ? ws_->defaultCodeAddress() : 0, this).exec();
    })->setStatusTip(tr("Retenir les noms des fonctions d'un programme, pour les retrouver dans un autre qui n'a pas de symboles"));
    anMenu->addAction(theme::icon("open"), tr("Dossiers de symboles PDB…"), this, [this] {
        bool ok = false;
        const QString text = QInputDialog::getMultiLineText(
            this, tr("Dossiers de symboles PDB"),
            tr("Un dossier par ligne. Le PDB d'un module y est cherché à plat (nom.pdb) ou au format symstore "
               "(nom.pdb/GUID/nom.pdb), après son chemin d'origine et le dossier du module. _NT_SYMBOL_PATH est "
               "aussi lu."),
            QSettings().value(QStringLiteral("symbols/pdbPath")).toStringList().join(QLatin1Char('\n')), &ok);
        if (!ok) return;
        QStringList dirs;
        for (const QString& line : text.split(QLatin1Char('\n')))
            if (!line.trimmed().isEmpty()) dirs << line.trimmed();
        QSettings().setValue(QStringLiteral("symbols/pdbPath"), dirs);
        std::vector<std::string> list;
        for (const QString& d : dirs) list.push_back(d.toStdString());
        cm::setPdbSearchPath(std::move(list));
        ws_->reloadSymbols();
        ws_->reportDebugInfo();
    });

    auto* memoryMenu = menuBar()->addMenu(tr("&Mémoire"));
    memoryMenu->setObjectName(QStringLiteral("memoryMenu"));
    for (const char* id : {"hex", "memorymap", "modules", "heap", "memorydiff"})
        for (const ToolInfo& t : tools::all())
            if (t.id == QLatin1String(id)) memoryMenu->addAction(theme::icon(t.icon), t.title, this, [this, id = t.id] { showDock(id); });
    memoryMenu->addSeparator();
    memoryMenu->addAction(theme::icon("memory"), tr("Régions mémoire…"), this, &MainWindow::openRegions);
    memoryMenu->addAction(theme::icon("struct"), tr("Dissection de structures…"), QKeySequence(tr("Ctrl+Shift+D")), this,
                          [this] { openStructure(QString()); });
    memoryMenu->addAction(theme::icon("pointer"), tr("Scan de pointeurs…"), this, [this] { openPointerScan(0); });

    auto* cheatMenu = menuBar()->addMenu(tr("&Triche"));
    auto* tableMenu = cheatMenu->addMenu(tr("Tables"));
    tableMenu->addAction(theme::icon("new"), tr("Nouvelle table"), this, &MainWindow::newTable);
    tableMenu->addAction(theme::icon("open"), tr("Ouvrir une table…"), QKeySequence(tr("Ctrl+Shift+O")), this, &MainWindow::loadTableDialog);
    saveTableAct_ = tableMenu->addAction(theme::icon("save"), tr("Enregistrer la table"), QKeySequence::Save, this, [this] { saveTable(false); });
    // Même raccourci pour le fichier hexa : un seul des deux le porte à la fois (sinon « Ambiguous shortcut »).
    saveTableAct_->setObjectName("saveTable");
    saveHexAct_ = new QAction(tr("Enregistrer le fichier hexa"), this);
    saveHexAct_->setObjectName("saveHexFile");
    saveHexAct_->setShortcutContext(Qt::ApplicationShortcut); // aussi dans un panneau flottant
    connect(saveHexAct_, &QAction::triggered, this, [this] { HexHub::of(*ws_)->saveActive(this); });
    addAction(saveHexAct_);
    connect(qApp, &QApplication::focusChanged, this, [this](QWidget*, QWidget* now) { updateSaveShortcut(now); });
    tableMenu->addAction(tr("Enregistrer la table sous…"), QKeySequence::SaveAs, this, [this] { saveTable(true); });
    auto* scanMenu = cheatMenu->addMenu(tr("Adresses et scripts"));
    scanMenu->addAction(theme::icon("add"), tr("Ajouter une adresse…"), this, [this] {
        if (requireProcess()) CheatTableTool::addAddressDialog(*ws_, this);
    });
    scanMenu->addAction(theme::icon("script"), tr("Nouveau script…"), this, [this] { CheatTableTool::newScriptDialog(*ws_, this); });
    auto* trainerMenu = cheatMenu->addMenu(tr("Trainer"));
    trainerMenu->addAction(theme::icon("trainer"), tr("Générer un trainer autonome…"), QKeySequence(tr("Ctrl+T")), this,
                         &MainWindow::generateTrainer);

    // Affichage : chaque outil, par rubrique, et la disposition de la page.
    auto* viewMenu = menuBar()->addMenu(tr("&Affichage"));
    QHash<QString, QMenu*> toolMenus;
    for (const ToolInfo& t : tools::all()) {
        QMenu* groupMenu = toolMenus.value(t.group);
        if (!groupMenu) {
            groupMenu = viewMenu->addMenu(t.group);
            toolMenus.insert(t.group, groupMenu);
        }
        QAction* a = docks_.value(t.id)->toggleViewAction();
        a->setIcon(theme::icon(t.icon));
        a->setText(t.title);
        groupMenu->addAction(a);
    }
    viewMenu->addSeparator();
    auto* layoutMenu = viewMenu->addMenu(theme::icon("layout"), tr("Dispositions"));
    layoutMenu->addAction(tr("Disposition par défaut de la page"), this, [this] {
        flushFloatingContainers();
        applyDefaultLayout(page_);
    });
    layoutMenu->addAction(tr("Enregistrer la disposition…"), this, &MainWindow::saveLayoutProfile);
    layoutMenu->addAction(tr("Charger une disposition…"), this, &MainWindow::loadLayoutProfile);
    auto* textMenu = viewMenu->addMenu(tr("Taille du texte"));
    auto* largerText = textMenu->addAction(tr("Agrandir"), this, [this] { changeFontSize(1); });
    largerText->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_Plus));
    auto* smallerText = textMenu->addAction(tr("Réduire"), this, [this] { changeFontSize(-1); });
    smallerText->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_Minus));
    textMenu->addAction(tr("Réinitialiser"), this, &MainWindow::resetFontSize);
    auto* contrast = viewMenu->addAction(tr("Contraste renforcé"), this, [this](bool on) {
        QSettings().setValue(QStringLiteral("ui/highContrast"), on);
        refreshAppearance();
    });
    contrast->setCheckable(true);
    contrast->setChecked(QSettings().value(QStringLiteral("ui/highContrast"), false).toBool());
    auto* hexFocus = viewMenu->addAction(theme::icon("hex"), tr("Mode éditeur hexa"), this, [this](bool on) { toggleHexFocus(on); });
    hexFocus->setCheckable(true);
    hexFocus->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_F));
    hexFocus->setShortcutContext(Qt::WindowShortcut);
    // Langue de l'interface : prise en compte au prochain démarrage.
    auto* langMenu = viewMenu->addMenu(tr("Langue"));
    auto* langGroup = new QActionGroup(langMenu);
    const QString current = QSettings().value(QStringLiteral("language"), QStringLiteral("auto")).toString();
    for (auto [code, label] : {std::pair{"auto", QT_TR_NOOP("Automatique (système)")}, std::pair{"fr", "Français"}, std::pair{"en", "English"}}) {
        QAction* a = langMenu->addAction(code == QLatin1String("auto") ? tr(label) : QString::fromUtf8(label));
        a->setCheckable(true);
        a->setChecked(current == QLatin1String(code));
        langGroup->addAction(a);
        connect(a, &QAction::triggered, this, [this, code = QString::fromLatin1(code)] {
            QSettings().setValue(QStringLiteral("language"), code);
            QMessageBox::information(this, tr("Langue"), tr("Le changement de langue sera appliqué au prochain démarrage de DollyDbg."));
        });
    }
    viewMenu->addSeparator();
    auto* nextDock = viewMenu->addAction(tr("Panneau suivant"));
    nextDock->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_Tab));
    connect(nextDock, &QAction::triggered, this, [this] { cycleDockFocus(1); });
    auto* previousDock = viewMenu->addAction(tr("Panneau précédent"));
    previousDock->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_Tab));
    connect(previousDock, &QAction::triggered, this, [this] { cycleDockFocus(-1); });

    auto* nextTab = viewMenu->addAction(tr("Onglet suivant du panneau"));
    nextTab->setShortcut(QKeySequence(Qt::ALT | Qt::Key_PageDown));
    connect(nextTab, &QAction::triggered, this, [this] { cycleDockTab(1); });
    auto* previousTab = viewMenu->addAction(tr("Onglet précédent du panneau"));
    previousTab->setShortcut(QKeySequence(Qt::ALT | Qt::Key_PageUp));
    connect(previousTab, &QAction::triggered, this, [this] { cycleDockTab(-1); });

    auto* help = menuBar()->addMenu(tr("&Aide"));
    help->addAction(theme::icon("info"), tr("Tutoriels…"), this, [this] { openGuide(); });
    help->addAction(theme::icon("modules"), tr("Greffons…"), this, [this] { showPluginsDialog(); });
#ifdef Q_OS_WIN
    // Mise à jour : seulement la version Windows (sous Linux, pacman ou l'AppImage s'en chargent).
    help->addAction(theme::icon("refresh"), tr("Rechercher les mises à jour…"), this, [this] { checkForUpdates(true); });
    auto* autoUpdate = help->addAction(tr("Rechercher les mises à jour au démarrage"));
    autoUpdate->setCheckable(true);
    autoUpdate->setChecked(QSettings().value("update/auto", true).toBool());
    connect(autoUpdate, &QAction::toggled, this, [](bool on) { QSettings().setValue("update/auto", on); });
    // Fichiers remplacés par la mise à jour précédente et archive téléchargée : supprimés une fois redémarré.
    updater::removeReplacedFiles(QCoreApplication::applicationDirPath());
    QDir(updater::workDirectory()).removeRecursively();
    // Au plus une vérification par jour, quelques secondes après l'ouverture.
    const auto last = QSettings().value("update/lastCheck").toDateTime();
    if (autoUpdate->isChecked() && (!last.isValid() || last.secsTo(QDateTime::currentDateTimeUtc()) > 24 * 3600))
        QTimer::singleShot(5000, this, [this] { checkForUpdates(false); });
    help->addSeparator();
#endif
    help->addAction(tr("À propos de DollyDbg"), this, [this] {
        QMessageBox::about(this, tr("À propos de DollyDbg"),
                           tr("<h3>DollyDbg %1</h3>"
                              "<p>Débogueur et environnement de rétro-ingénierie libre pour les programmes x86 et x64, sous Linux "
                              "et Windows (et les programmes Windows sous Wine).</p>"
                              "<p>Débogage pas à pas et conditionnel, points d'arrêt logiciels et matériels, désassemblage et graphe "
                              "des fonctions, analyse des binaires, recherche et édition de la mémoire, patchs, scripts Lua et "
                              "assistant d'analyse par modèle de langage, local ou en ligne.</p>"
                              "<p>Licence GPL-3.0 ou ultérieure. Interface ancrable : Qt Advanced Docking System.</p>"
                              "<p>Développé par Antidote1911 — <a href=\"https://github.com/Antidote1911/dollydbg\">github.com/Antidote1911/dollydbg</a></p>")
                               .arg(QStringLiteral(DOLLYDBG_VERSION)));
    });

    auto* palette = new QAction(tr("Palette de commandes"), this);
    palette->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_K));
    palette->setShortcutContext(Qt::WindowShortcut);
    connect(palette, &QAction::triggered, this, &MainWindow::showCommandPalette);
    addAction(palette);

    // Barre du débogueur.
    auto* tb = addToolBar(tr("Débogueur"));
    tb->setObjectName("debugToolbar");
    tb->setMovable(false);
    tb->setIconSize(QSize(20, 20));
    tb->addAction(openAct_);
    tb->addAction(launchAct_);
    tb->addAction(attachAct_);
    if (auto* b = qobject_cast<QToolButton*>(tb->widgetForAction(attachAct_))) b->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    tb->addSeparator();
    for (QAction* a : {runAct_, pauseAct_, stepIntoAct_, stepOverAct_, stepOutAct_, runToAct_}) tb->addAction(a);
    tb->addSeparator();
    tb->addAction(bpAct_);
    tb->addAction(traceAct_);
    tb->addSeparator();
    debugState_ = new QLabel;
    debugState_->setObjectName("DebugState");
    tb->addWidget(debugState_);
}

bool MainWindow::eventFilter(QObject* watched, QEvent* event)
{
    if (event->type() == QEvent::KeyPress && static_cast<QKeyEvent*>(event)->key() == Qt::Key_F1 &&
        !(static_cast<QKeyEvent*>(event)->modifiers() & (Qt::ControlModifier | Qt::AltModifier | Qt::ShiftModifier))) {
        QString id;
        if (auto* widget = qobject_cast<QWidget*>(watched)) {
            for (QWidget* w = widget; w; w = w->parentWidget())
                if (docks_.contains(w->objectName())) {
                    id = w->objectName();
                    break;
                }
        }
        static const QSet<QString> documented = {QStringLiteral("cpu"), QStringLiteral("breakpoints"), QStringLiteral("hexsearch"),
                                                 QStringLiteral("hexcompare"), QStringLiteral("hexreport"), QStringLiteral("templates"), QStringLiteral("graph"),
                                                 QStringLiteral("log"), QStringLiteral("calltrace"), QStringLiteral("decompiler"),
                                                 QStringLiteral("functions"), QStringLiteral("watches"), QStringLiteral("calltree"),
                                                 QStringLiteral("heap"), QStringLiteral("memorydiff"),
                                                 QStringLiteral("imports"), QStringLiteral("source"), QStringLiteral("classes"), QStringLiteral("programstudy")};
        openGuide(documented.contains(id) ? QStringLiteral("outil-%1").arg(id) : QStringLiteral("outils"));
        return true;
    }
    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::openGuide(const QString& fragment)
{
    const QString app = QCoreApplication::applicationDirPath();
    // Aide des panneaux (F1) ; sans fragment, l'index des tutoriels installés avec DollyDbg.
    const QString tutorials = cm::language() == cm::Lang::English ? QStringLiteral("tutorials/index.html") : QStringLiteral("tutoriels/index.html");
    const QString page = fragment.isEmpty() ? tutorials : QStringLiteral("aide.html");
    const QStringList candidates = {app + QStringLiteral("/docs/") + page, QDir::cleanPath(app + QStringLiteral("/../docs/") + page),
                                    QDir::cleanPath(app + QStringLiteral("/../share/doc/dollydbg/") + page)};
    for (const QString& path : candidates)
        if (QFileInfo::exists(path)) {
            QUrl url = QUrl::fromLocalFile(path);
            if (!fragment.isEmpty()) url.setFragment(fragment);
            QDesktopServices::openUrl(url);
            return;
        }
    QMessageBox::warning(this, tr("Guide"), tr("Les tutoriels et l'aide sont introuvables (dossier docs)."));
}

static QWidget* panelFocusTarget(QWidget* root)
{
    if (!root || !root->isVisible()) return nullptr;
    auto acceptsTab = [](QWidget* w) {
        return w && w->isVisible() && w->isEnabled() && (w->focusPolicy() & Qt::TabFocus);
    };
    QWidget* last = root->focusWidget();
    if (acceptsTab(last) && (last == root || root->isAncestorOf(last))) return last;
    QWidget* target = root;
    do {
        if ((target == root || root->isAncestorOf(target)) && acceptsTab(target)) return target;
        target = target->nextInFocusChain();
    } while (target != root);
    return nullptr;
}

void MainWindow::cycleDockTab(int direction)
{
    for (QWidget* w = QApplication::focusWidget(); w; w = w->parentWidget()) {
        auto* area = qobject_cast<ads::CDockAreaWidget*>(w);
        if (!area) continue;
        const auto tabs = area->openedDockWidgets();
        const auto current = tabs.indexOf(area->currentDockWidget());
        if (tabs.size() < 2 || current < 0) return;
        auto* tab = tabs[(current + direction + tabs.size()) % tabs.size()];
        area->setCurrentDockWidget(tab);
        QWidget* target = panelFocusTarget(tab->widget());
        if (!target) target = tab->widget(); // un onglet en lecture seule doit aussi pouvoir être quitté
        if (target) target->setFocus(Qt::ShortcutFocusReason);
        return;
    }
}

void MainWindow::cycleDockFocus(int direction)
{
    QList<QWidget*> targets;
    QWidget* focus = QApplication::focusWidget();
    int current = -1;
    for (const ToolInfo& info : tools::all()) {
        QWidget* root = toolWidget(info.id); // dans son panneau ou au centre
        QWidget* target = panelFocusTarget(root);
        if (!target) continue;
        if (focus == root || root->isAncestorOf(focus)) current = targets.size();
        targets << target;
    }
    if (targets.isEmpty()) return;
    if (current < 0) current = direction > 0 ? targets.size() - 1 : 0;
    const int next = (current + direction + targets.size()) % targets.size();
    targets[next]->setFocus(direction > 0 ? Qt::TabFocusReason : Qt::BacktabFocusReason);
}

void MainWindow::showCommandPalette()
{
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Palette de commandes"));
    dialog.setModal(true);
    dialog.resize(680, 460);

    auto* layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(12, 12, 12, 12);
    layout->setSpacing(8);
    auto* filter = new QLineEdit(&dialog);
    filter->setPlaceholderText(tr("Rechercher une commande…"));
    filter->setClearButtonEnabled(true);
    auto* list = new QListWidget(&dialog);
    list->setSelectionMode(QAbstractItemView::SingleSelection);
    list->setUniformItemSizes(true);
    layout->addWidget(filter);
    layout->addWidget(list, 1);

    // Les actions sont celles des menus, donc la palette reste automatiquement
    // synchronisée avec les greffons et les nouveaux outils ajoutés à l'interface.
    QVector<QAction*> commands;
    QSet<QAction*> seen;
    for (QAction* action : menuBar()->findChildren<QAction*>()) {
        if (action->isSeparator() || action->menu() || action->text().trimmed().isEmpty() || !action->isEnabled() || seen.contains(action)) continue;
        seen.insert(action);
        commands.push_back(action);
    }

    auto rebuild = [&] {
        const QString query = filter->text().trimmed();
        list->clear();
        for (QAction* action : commands) {
            QString label = action->text();
            label.remove(QLatin1Char('&'));
            const QString shortcut = action->shortcut().toString(QKeySequence::NativeText);
            if (!query.isEmpty() && !label.contains(query, Qt::CaseInsensitive) &&
                !shortcut.contains(query, Qt::CaseInsensitive))
                continue;
            auto* item = new QListWidgetItem(action->icon(), label, list);
            if (!shortcut.isEmpty()) item->setText(label + QStringLiteral("    [") + shortcut + QLatin1Char(']'));
            item->setData(Qt::UserRole, QVariant::fromValue<quintptr>(reinterpret_cast<quintptr>(action)));
        }
        if (list->count()) list->setCurrentRow(0);
    };
    auto trigger = [&](QListWidgetItem* item) {
        if (!item) return;
        auto* action = reinterpret_cast<QAction*>(item->data(Qt::UserRole).value<quintptr>());
        if (action && action->isEnabled()) {
            action->trigger();
            dialog.accept();
        }
    };
    connect(filter, &QLineEdit::textChanged, &dialog, rebuild);
    connect(list, &QListWidget::itemDoubleClicked, &dialog, trigger);
    connect(filter, &QLineEdit::returnPressed, &dialog, [&, list] { trigger(list->currentItem()); });
    rebuild();
    filter->setFocus();
    dialog.exec();
}

void MainWindow::toggleHexFocus(bool enabled)
{
    if (page_ != PageHex) {
        if (!enabled) return;
        setPage(PageHex);
    }
    static const char* const auxiliary[] = {"inspector", "bookmarks", "hexinfo", "templates", "hexsearch", "hexcompare", "hexreport", "log", "console"};
    if (enabled) {
        hexFocusVisibility_.clear();
        for (const char* id : auxiliary) {
            auto* d = dock(id);
            if (!d) continue;
            hexFocusVisibility_.insert(QString::fromLatin1(id), d->isVisible());
            d->toggleView(false);
        }
    } else {
        for (const char* id : auxiliary) {
            auto it = hexFocusVisibility_.find(QString::fromLatin1(id));
            if (it != hexFocusVisibility_.end()) dock(id)->toggleView(it.value());
        }
        hexFocusVisibility_.clear();
    }
}

void MainWindow::saveLayoutProfile()
{
    flushFloatingContainers();
    const QString path = QFileDialog::getSaveFileName(this, tr("Enregistrer la disposition"), QStringLiteral("dollydbg.layout"),
                                                      tr("Dispositions DollyDbg (*.layout);;Tous les fichiers (*)"));
    if (path.isEmpty()) return;
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly) || file.write(dm_->saveState(LayoutVersion)) < 0)
        QMessageBox::warning(this, tr("Disposition"), tr("Impossible d'écrire le fichier."));
}

void MainWindow::loadLayoutProfile()
{
    const QString path = QFileDialog::getOpenFileName(this, tr("Charger une disposition"), QString(),
                                                      tr("Dispositions DollyDbg (*.layout);;Tous les fichiers (*)"));
    if (path.isEmpty()) return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        QMessageBox::warning(this, tr("Disposition"), tr("Impossible de lire le fichier."));
        return;
    }
    const QByteArray state = file.readAll();
    if (!dm_->restoreState(state, LayoutVersion)) {
        QMessageBox::warning(this, tr("Disposition"), tr("La disposition est invalide ou incompatible avec cette version."));
        return;
    }
    if (ads::CDockWidget* d = dock(centerTool_); d && !d->isClosed()) d->toggleView(false);
    pageStates_[page_] = state;
}

void MainWindow::changeFontSize(int delta)
{
    QSettings settings;
    const int current = settings.value("ui/fontSize", theme::DefaultFontPoints).toInt();
    settings.setValue("ui/fontSize", std::clamp(current + delta, 8, 24));
    refreshAppearance();
}

void MainWindow::resetFontSize()
{
    QSettings().remove(QStringLiteral("ui/fontSize"));
    refreshAppearance();
}

void MainWindow::refreshAppearance()
{
    theme::applyAppearance(*qApp);
    dm_->setStyleSheet(baseDockStyle_ + theme::dockStyleSheet());
}

QWidget* MainWindow::createPageBar()
{
    auto* bar = new QWidget;
    bar->setObjectName("PageBar");
    bar->setAttribute(Qt::WA_StyledBackground);
    bar->setMinimumHeight(54);
    auto* l = new QHBoxLayout(bar);
    l->setContentsMargins(16, 0, 16, 0);
    l->setSpacing(0);

    auto* left = new QWidget;
    left->setFixedWidth(230);
    auto* ll = new QHBoxLayout(left);
    ll->setContentsMargins(0, 0, 0, 0);
    ll->setSpacing(0);
    auto* a = new QLabel(QStringLiteral("DOLLY"));
    a->setObjectName("Brand");
    auto* b = new QLabel(QStringLiteral("DBG"));
    b->setObjectName("BrandAccent");
    ll->addWidget(a);
    ll->addWidget(b);
    ll->addStretch(1);
    l->addWidget(left);
    l->addStretch(1);

    pageButtons_ = new QButtonGroup(this);
    pageButtons_->setExclusive(true);
    const std::tuple<Page, QString, QString, QString> pages[] = {
        {PageDebug, "bug", tr("Débogage"), QStringLiteral("Shift+1")},
        {PageMemory, "memory", tr("Mémoire"), QStringLiteral("Shift+2")},
        {PageCheat, "search", tr("Triche"), QStringLiteral("Shift+3")},
        {PageAnalysis, "analysis", tr("Analyse"), QStringLiteral("Shift+4")},
        {PageHex, "hex", tr("Hexa"), QStringLiteral("Shift+5")},
        {PageLab, "lab", tr("Labo"), QStringLiteral("Shift+6")},
    };
    for (const auto& [page, icon, label, key] : pages) {
        auto* btn = new QToolButton;
        btn->setCheckable(true);
        btn->setFocusPolicy(Qt::NoFocus); // sinon le cadre de focus reste sur la première page : un clic ne le déplace pas
        btn->setIcon(theme::icon(icon));
        btn->setIconSize(QSize(22, 22));
        btn->setText(label);
        btn->setToolButtonStyle(Qt::ToolButtonTextUnderIcon);
        btn->setToolTip(QStringLiteral("%1 (%2)").arg(label, key));
        btn->setShortcut(QKeySequence(key));
        pageButtons_->addButton(btn, page);
        l->addWidget(btn);
    }
    l->addStretch(1);
    auto* right = new QWidget; // même largeur que la marque, pour centrer les pages
    right->setFixedWidth(230);
    l->addWidget(right);
    connect(pageButtons_, &QButtonGroup::idClicked, this, [this](int id) { setPage(Page(id)); });
    return bar;
}

void MainWindow::setPage(Page page)
{
    flushFloatingContainers();
    // Page quittée avant que ses proportions soient posées : rien à retenir, elles le seront à son retour.
    if (pageShown_ && page != page_) pageStates_[page_] = layoutPending_ ? QByteArray() : dm_->saveState(LayoutVersion);
    layoutPending_ = false;
    page_ = page;
    pageShown_ = true;
    if (pageButtons_ && pageButtons_->button(page)) pageButtons_->button(page)->setChecked(true);
    placeCenter(page);
    if (pageStates_[page].isEmpty() || !dm_->restoreState(pageStates_[page], LayoutVersion)) applyDefaultLayout(page);
    if (ads::CDockWidget* d = dock(centerTool_); d && !d->isClosed()) d->toggleView(false);
}

void MainWindow::applyDefaultLayout(Page page)
{
    // addDockWidget() déplace un panneau déjà ancré. Les panneaux sont rouverts avant d'être déplacés :
    // déplacé alors qu'il est fermé, un panneau laisserait un onglet caché dans sa nouvelle zone.
    for (ads::CDockWidget* d : std::as_const(docks_)) {
        if (d->isAutoHide()) d->setAutoHide(false);
        d->toggleView(true);
    }
    auto tabs = [&](ads::CDockAreaWidget* area, std::initializer_list<const char*> ids) {
        for (const char* id : ids) dm_->addDockWidgetTabToArea(dock(id), area);
    };
    auto add = [&](ads::DockWidgetArea where, const char* id, ads::CDockAreaWidget* beside = nullptr) {
        return dm_->addDockWidget(where, dock(id), beside);
    };
    ads::CDockAreaWidget* center = center_->dockAreaWidget();
    QStringList visible;
    switch (page) {
    case PageDebug: {
        // Au centre le CPU, l'hexa en dessous ; à droite les registres au-dessus de la pile ;
        // en bas à droite points d'arrêt, threads et journal.
        ads::CDockAreaWidget* regs = add(ads::RightDockWidgetArea, "registers");
        ads::CDockAreaWidget* stack = add(ads::BottomDockWidgetArea, "stack", regs);
        tabs(stack, {"callstack", "locals", "watches", "notes"});
        // La calculatrice reste accessible sous les registres, même sans fenêtre flottante.
        if (auto* calculator = dock("calculator")) dm_->addDockWidgetTabToArea(calculator, stack);
        ads::CDockAreaWidget* hex = add(ads::BottomDockWidgetArea, "hex", center);
        ads::CDockAreaWidget* bps = add(ads::RightDockWidgetArea, "breakpoints", hex);
        tabs(bps, {"threads", "log", "console", "assistant", "output"});
        tabs(hex, {"memorymap", "modules", "patches"});
        visible = {"registers", "stack", "callstack", "locals", "watches", "hex", "breakpoints", "threads", "notes", "patches", "log", "console", "assistant", "output"};
        break;
    }
    case PageMemory: {
        // À gauche la carte mémoire et les modules au-dessus du journal ; au centre l'hexa au-dessus du CPU.
        ads::CDockAreaWidget* map = add(ads::LeftDockWidgetArea, "memorymap");
        tabs(map, {"modules", "heap"});
        tabs(add(ads::BottomDockWidgetArea, "cpu", center), {"memorydiff"});
        ads::CDockAreaWidget* log = add(ads::BottomDockWidgetArea, "log", map);
        tabs(log, {"console", "patches", "notes", "registers", "stack", "breakpoints", "threads"});
        tabs(map, {"inspector", "bookmarks", "templates", "hexsearch"});
        visible = {"memorymap", "modules", "heap", "cpu", "memorydiff", "log", "console", "patches", "notes", "inspector", "bookmarks", "templates", "hexsearch"};
        break;
    }
    case PageCheat: {
        // Au centre la recherche de valeurs, la table de triche en dessous ; à droite l'hexa au-dessus du CPU.
        ads::CDockAreaWidget* hex = add(ads::RightDockWidgetArea, "hex");
        tabs(hex, {"memorymap"});
        ads::CDockAreaWidget* cpu = add(ads::BottomDockWidgetArea, "cpu", hex);
        tabs(cpu, {"history", "speedhack", "log", "console"});
        ads::CDockAreaWidget* table = add(ads::BottomDockWidgetArea, "cheattable", center);
        tabs(table, {"registers", "stack", "breakpoints", "threads", "modules"});
        visible = {"cheattable", "hex", "memorymap", "cpu", "history", "speedhack", "log", "console"};
        break;
    }
    case PageHex: {
        // Éditeur hexa au centre ; inspecteur, signets et informations à droite au-dessus des modèles ;
        // en bas la recherche, la comparaison, l'hexa de la mémoire et le journal.
        ads::CDockAreaWidget* insp = add(ads::RightDockWidgetArea, "inspector");
        tabs(insp, {"bookmarks", "hexinfo"});
        add(ads::BottomDockWidgetArea, "templates", insp);
        ads::CDockAreaWidget* search = add(ads::BottomDockWidgetArea, "hexsearch", center);
        tabs(search, {"hexcompare", "hexreport", "hex", "log", "console"});
        visible = {"hex", "inspector", "bookmarks", "hexinfo", "templates", "hexsearch", "hexcompare", "hexreport", "log", "console"};
        break;
    }
    case PageAnalysis: {
        // À gauche les fonctions (et les chaînes) ; au centre le graphe au-dessus des résultats, de l'hexa et du
        // journal ; à droite le CPU sur toute la hauteur.
        ads::CDockAreaWidget* fns = add(ads::LeftDockWidgetArea, "functions");
        tabs(fns, {"calltree", "strings", "classes", "imports"});
        if (dock("programstudy")) tabs(fns, {"programstudy"});
        tabs(add(ads::RightDockWidgetArea, "cpu"), {"decompiler", "source"});
        ads::CDockAreaWidget* res = add(ads::BottomDockWidgetArea, "results", center);
        tabs(res, {"hex", "log", "console", "assistant", "notes"});
        visible = {"functions", "calltree", "strings", "classes", "imports", "programstudy", "cpu", "decompiler", "source", "results", "hex", "log", "console", "assistant", "notes"};
        break;
    }
    case PageLab: {
        // Au centre les expériences ; à gauche les fonctions à étudier, à droite le CPU, en bas l'hexa et le journal.
        ads::CDockAreaWidget* fns = add(ads::LeftDockWidgetArea, "functions");
        tabs(fns, {"strings"});
        ads::CDockAreaWidget* cpu = add(ads::RightDockWidgetArea, "cpu");
        ads::CDockAreaWidget* hex = add(ads::BottomDockWidgetArea, "hex", cpu);
        tabs(hex, {"registers", "stack", "callstack", "log", "console", "assistant", "notes"});
        visible = {"functions", "strings", "cpu", "hex", "registers", "stack", "callstack", "log", "console", "assistant", "notes"};
        break;
    }
    default: break;
    }
    visible.removeAll(centerTool_);
    // Panneaux absents de cette page : ancrés (fermés) avec le journal, présent sur toutes les pages. Laissés
    // hors de toute zone, ADS les mettrait dans une fenêtre flottante cachée, supprimée au prochain
    // restoreState() avec les panneaux qu'elle contient : la fenêtre garderait des pointeurs vers des panneaux détruits.
    if (ads::CDockAreaWidget* home = dock("log")->dockAreaWidget())
        for (ads::CDockWidget* d : std::as_const(docks_))
            if (!d->dockAreaWidget() || !d->dockContainer() || d->dockContainer()->isFloating())
                dm_->addDockWidgetTabToArea(d, home);
    // Visibilité explicite : un panneau fermé sur une autre page resterait fermé.
    for (auto it = docks_.cbegin(); it != docks_.cend(); ++it) it.value()->toggleView(visible.contains(it.key()));
    auto current = [&](const char* id) {
        if (centerTool_ != QLatin1String(id)) dock(id)->setAsCurrentTab();
    };
    current("cpu");
    current("hex");
    current("memorymap");
    current("breakpoints");
    current("stack");
    if (page == PageMemory) current("log");
    current("cheattable");
    current("functions");
    current("results");
    if (page == PageHex) {
        current("inspector");
        current("hexsearch");
    }
    if (page == PageMemory) current("memorymap");

    // Proportions posées une fois la géométrie calculée ; les zones sont relues à ce moment.
    const int generation = ++layoutGeneration_;
    layoutPending_ = true;
    QTimer::singleShot(0, this, [this, page, generation] {
        if (generation != layoutGeneration_ || page != page_) return;
        layoutPending_ = false;
        const int w = dm_->width(), h = dm_->height();
        ads::CDockAreaWidget* center = center_->dockAreaWidget();
        if (page == PageDebug) {
            const int right = std::max(380, int(w * 0.28));
            const int hexWidth = std::min((w - right) * 11 / 20, std::max(600, (w - right) / 2)); // 16 octets et leur texte
            setSplitSizes(center, Qt::Horizontal, {w - right, right});
            setSplitSizes(center, Qt::Vertical, {int(h * 0.64), h - int(h * 0.64)});
            setSplitSizes(dock("registers")->dockAreaWidget(), Qt::Vertical, {int(h * 0.5), h - int(h * 0.5)});
            setSplitSizes(dock("hex")->dockAreaWidget(), Qt::Horizontal, {hexWidth, (w - right) - hexWidth});
        } else if (page == PageMemory) {
            const int left = std::max(560, int(w * 0.36)); // carte : noms de fichiers entiers
            setSplitSizes(dock("memorymap")->dockAreaWidget(), Qt::Horizontal, {left, w - left});
            setSplitSizes(dock("memorymap")->dockAreaWidget(), Qt::Vertical, {int(h * 0.7), h - int(h * 0.7)});
            setSplitSizes(center, Qt::Vertical, {int(h * 0.6), h - int(h * 0.6)});
        } else if (page == PageAnalysis) {
            const int left = std::max(356, int(w * 0.24)), right = std::max(420, int(w * 0.3));
            setSplitSizes(center, Qt::Horizontal, {left, std::max(320, w - left - right), right});
            setSplitSizes(center, Qt::Vertical, {int(h * 0.66), h - int(h * 0.66)});
        } else if (page == PageLab) {
            const int left = std::max(356, int(w * 0.22)), right = std::max(420, int(w * 0.3));
            setSplitSizes(center, Qt::Horizontal, {left, std::max(420, w - left - right), right});
            setSplitSizes(dock("cpu")->dockAreaWidget(), Qt::Vertical, {int(h * 0.64), h - int(h * 0.64)});
        } else if (page == PageHex) {
            // L'éditeur est l'outil principal de cette page : les panneaux
            // auxiliaires restent accessibles, mais ne doivent pas lui voler
            // la moitié de la surface utile.
            const int right = std::max(380, int(w * 0.26));
            setSplitSizes(center, Qt::Horizontal, {w - right, right});
            // La recherche (champ, remplacement, options, boutons) et ses résultats ont besoin d'environ
            // 260 px : en dessous, les champs sont écrasés et une saisie au clavier part dans l'éditeur.
            const int bottom = std::min(h / 2, std::max(260, int(h * 0.3)));
            setSplitSizes(center, Qt::Vertical, {h - bottom, bottom});
            setSplitSizes(dock("inspector")->dockAreaWidget(), Qt::Vertical, {int(h * 0.45), h - int(h * 0.45)});
        } else if (page == PageCheat) {
            const int left = std::max(700, int(w * 0.58));
            setSplitSizes(center, Qt::Horizontal, {left, w - left});
            setSplitSizes(center, Qt::Vertical, {int(h * 0.55), h - int(h * 0.55)});
            setSplitSizes(dock("hex")->dockAreaWidget(), Qt::Vertical, {int(h * 0.5), h - int(h * 0.5)});
        }
    });
}

void MainWindow::flushFloatingContainers()
{
    // ADS supprime ses fenêtres flottantes devenues inutiles en différé (deleteLater) : enregistrer ou
    // restaurer une disposition à ce moment pourrait y placer des panneaux, détruits ensuite avec elle.
    QList<QPointer<QWidget>> floating;
    for (QWidget* w : QApplication::topLevelWidgets())
        if (qobject_cast<ads::CFloatingDockContainer*>(w)) floating << w;
    for (const QPointer<QWidget>& f : std::as_const(floating))
        if (f) QCoreApplication::sendPostedEvents(f, QEvent::DeferredDelete);
}

void MainWindow::showDock(const QString& id)
{
    ads::CDockWidget* d = dock(id);
    if (!d) return;
    // Panneau absent de la page courante mais qui a sa page : y aller plutôt que de l'ajouter ici.
    static const QHash<QString, Page> home{{"heap", PageMemory}, {"memorydiff", PageMemory}, {"scanner", PageCheat},   {"cheattable", PageCheat}, {"history", PageCheat},
                                           {"speedhack", PageCheat}, {"calltree", PageAnalysis}, {"functions", PageAnalysis}, {"strings", PageAnalysis}, {"classes", PageAnalysis}, {"imports", PageAnalysis}, {"programstudy", PageAnalysis},
                                           {"results", PageAnalysis}, {"graph", PageAnalysis}, {"lab", PageLab}, {"hexfiles", PageHex},
                                           {"inspector", PageHex},  {"templates", PageHex},   {"bookmarks", PageHex},
                                           {"hexsearch", PageHex},  {"hexinfo", PageHex},     {"hexcompare", PageHex},
                                           {"hexreport", PageHex}};
    if (id == centerTool_) return; // déjà au centre
    if (d->isClosed())
        if (auto it = home.find(id); it != home.end() && *it != page_) {
            setPage(*it);
            d = dock(id);
        }
    if (id == centerTool_) return;
    if (d->isClosed()) {
        // Décompilateur et code source : à côté du CPU, qu'ils traduisent ; ensemble, en onglets dans la même zone.
        ads::CDockAreaWidget* center = center_->dockAreaWidget();
        ads::CDockAreaWidget* area = d->dockAreaWidget();
        auto besideCpu = [center](ads::CDockAreaWidget* a) {
            auto* splitter = a ? qobject_cast<QSplitter*>(a->parentWidget()) : nullptr;
            return splitter && a != center && splitter == center->parentWidget() && splitter->orientation() == Qt::Horizontal;
        };
        const bool translation = id == QLatin1String("decompiler") || id == QLatin1String("source");
        ads::CDockWidget* other = translation ? dock(id == QLatin1String("source") ? "decompiler" : "source") : nullptr;
        if (other && page_ == PageDebug && !other->isClosed() && besideCpu(other->dockAreaWidget())) {
            if (area != other->dockAreaWidget()) {
                d->toggleView(true); // déplacé fermé, il laisserait un onglet caché
                dm_->addDockWidgetTabToArea(d, other->dockAreaWidget());
            } else {
                d->toggleView(true);
            }
        } else if (translation && page_ == PageDebug && !(besideCpu(area) && area->dockWidgetsCount() == 1)) {
            const int width = center->width();
            d->toggleView(true); // déplacé fermé, il laisserait un onglet caché
            dm_->addDockWidget(ads::RightDockWidgetArea, d, center);
            setSplitSizes(center, Qt::Horizontal, {width * 11 / 20, width - width * 11 / 20});
        } else {
            // Panneau plus récent que la disposition enregistrée : avec les fonctions, pas dans une fenêtre à part.
            static const QHash<QString, QString> neighbour{{"heap", "memorymap"}, {"memorydiff", "cpu"}, {"calltrace", "log"}, {"calltree", "functions"}, {"classes", "functions"}, {"imports", "functions"}, {"programstudy", "functions"}, {"watches", "locals"}, {"source", "cpu"}};
            if (const QString near = neighbour.value(id); !near.isEmpty() && !area)
                if (ads::CDockAreaWidget* home = dock(near)->dockAreaWidget()) dm_->addDockWidgetTabToArea(d, home);
            d->toggleView(true);
        }
    }
    d->setAsCurrentTab();
    d->raise();
}

void MainWindow::runUntilConditionDialog()
{
    if (!ws_->stopped()) return;
    QDialog dlg(this);
    dlg.setWindowTitle(tr("Exécuter jusqu'à une condition"));
    auto* form = new QFormLayout(&dlg);
    auto* cond = new QLineEdit(QSettings().value(QStringLiteral("debugger/untilCondition")).toString());
    cond->setPlaceholderText(QStringLiteral("rax == 5"));
    cond->setToolTip(tr("Même syntaxe que la condition d'un point d'arrêt : registres, [mémoire], ==, !=, <, >, &&, ||."));
    auto* max = new QSpinBox;
    max->setRange(1, 100'000'000);
    max->setValue(QSettings().value(QStringLiteral("debugger/untilMax"), 1'000'000).toInt());
    max->setGroupSeparatorShown(true);
    auto* over = new QCheckBox(tr("Exécuter les call en entier (plus rapide)"));
    over->setChecked(QSettings().value(QStringLiteral("debugger/untilOverCalls"), true).toBool());
    form->addRow(tr("Condition :"), cond);
    form->addRow(tr("Au plus (instructions) :"), max);
    form->addRow(QString(), over);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    if (dlg.exec() != QDialog::Accepted || cond->text().trimmed().isEmpty()) return;
    QSettings().setValue(QStringLiteral("debugger/untilCondition"), cond->text().trimmed());
    QSettings().setValue(QStringLiteral("debugger/untilMax"), max->value());
    QSettings().setValue(QStringLiteral("debugger/untilOverCalls"), over->isChecked());
    std::string err;
    if (!ws_->debugger()->runUntilCondition(cond->text().trimmed().toStdString(), max->value(), over->isChecked(), &err))
        QMessageBox::warning(this, tr("Exécuter jusqu'à une condition"), tr("Condition invalide : %1").arg(QString::fromStdString(err)));
    updateActions();
}

void MainWindow::updateActions()
{
    const bool open = ws_->isOpen(), attached = ws_->attached(), stopped = ws_->stopped();
    closeAct_->setEnabled(open);
    terminateAct_->setEnabled(open && ws_->process().isAlive());
    restartAct_->setEnabled(ws_->canRestart());
    attachAct_->setEnabled(open);
    attachAct_->setText(attached ? tr("Détacher le débogueur") : tr("Attacher le débogueur"));
    attachAct_->setIcon(theme::icon(attached ? "detach" : "bug"));
    pauseAct_->setEnabled(attached && !stopped);
    for (QAction* a : {runAct_, stepIntoAct_, stepOverAct_, stepOutAct_, runToAct_, traceAct_, untilRetAct_, untilBranchAct_,
                       userCodeAct_, untilCondAct_, nextLineAct_, intoLineAct_})
        a->setEnabled(stopped);
    if (unpackedAct_) unpackedAct_->setEnabled(stopped);
    passSigAct_->setEnabled(stopped && ws_->debugger()->signalPending());
    bpAct_->setEnabled(open);

    QString state;
    if (!open) state = tr("Aucun processus");
    else if (!attached) state = tr("Débogueur non attaché");
    else if (!stopped) state = tr("<span style='color:%1'>● En cours d'exécution</span>").arg(theme::Good.name());
    else {
        QString why = tr("pause");
        if (auto e = ws_->debugger()->lastStop())
            why = e->reason == StopReason::Breakpoint ? tr("point d'arrêt") : e->reason == StopReason::Step ? tr("pas")
                : e->reason == StopReason::Trace      ? tr("trace terminée")
                : e->reason == StopReason::Syscall    ? (e->syscallExit ? tr("retour d'appel système") : tr("appel système"))
                : e->reason == StopReason::Signal
                    ? QStringLiteral("<span style='color:%1'>%2</span>")
                          .arg(theme::Bad.name(), QString::fromStdString(DebugSession::signalName(e->signal)).section(QStringLiteral(" — "), 0, 0))
                    : tr("pause");
        state = tr("<span style='color:%1'>■ Arrêté</span> : %2 · thread %3").arg(theme::Accent.name(), why).arg(ws_->debugger()->currentThread());
    }
    debugState_->setText(state);
    processLabel_->setText(ws_->processLabel());
    QString title = QStringLiteral("DollyDbg");
    if (!tablePath_.isEmpty()) title += QStringLiteral(" — ") + QFileInfo(tablePath_).fileName();
    if (tableModified_ && ws_->table()->rowCount() > 0) title += QStringLiteral(" *");
    if (open) title += QStringLiteral(" — ") + QString::fromStdString(ws_->process().name());
    setWindowTitle(title);
}

void MainWindow::chooseProcess()
{
    ProcessDialog dlg(this);
    if (dlg.exec() != QDialog::Accepted || !dlg.selectedPid()) return;
    QString err;
    if (!ws_->openProcess(dlg.selectedPid(), dlg.attachDebugger(), &err)) {
        QMessageBox::warning(this, tr("Ouvrir un processus"), withPermissionHint(err));
    }
}

void MainWindow::attachTo(uint32_t pid)
{
    QString err;
    if (!ws_->openProcess(pid, true, &err))
        QMessageBox::warning(this, tr("Ouvrir un processus"), withPermissionHint(err));
}

void MainWindow::run(const QString& path)
{
    QString err;
    if (ws_->launch(path, &err)) return;
    if (headless_) { // pas de dialogue : personne ne le fermerait
        std::fprintf(stderr, "%s\n", err.toUtf8().constData());
        QCoreApplication::exit(1);
        return;
    }
    QMessageBox::warning(this, tr("Lancer un programme"), err);
}

void MainWindow::setHeadless(bool on)
{
    headless_ = on;
    if (!on) return;
    // Le journal va sur la sortie standard.
    connect(ws_, &Workspace::logMessage, this, [](const QString& line) {
        std::fprintf(stdout, "%s\n", line.toUtf8().constData());
        std::fflush(stdout);
    });
}

void MainWindow::launchProgram()
{
    const QString path = QFileDialog::getOpenFileName(this, tr("Lancer un programme sous le débogueur"),
                                                      QSettings().value("lastLaunchDir").toString());
    if (path.isEmpty()) return;
    QSettings().setValue("lastLaunchDir", QFileInfo(path).absolutePath());
    QString err;
    if (!ws_->launch(path, &err)) QMessageBox::warning(this, tr("Lancer un programme"), err);
}

void MainWindow::launchWithArguments()
{
    QSettings s;
    QDialog dlg(this);
    dlg.setWindowTitle(tr("Lancer avec des arguments"));
    auto* form = new QFormLayout(&dlg);
    auto field = [&](const QString& value, bool browse, const QString& title) {
        auto* row = new QWidget;
        auto* h = new QHBoxLayout(row);
        h->setContentsMargins(0, 0, 0, 0);
        auto* edit = new QLineEdit(value);
        edit->setMinimumWidth(420);
        h->addWidget(edit, 1);
        if (browse) {
            auto* b = new QPushButton(tr("Parcourir…"));
            h->addWidget(b);
            connect(b, &QPushButton::clicked, &dlg, [&dlg, edit, title] {
                const QString f = QFileDialog::getOpenFileName(&dlg, title, QFileInfo(edit->text()).absolutePath());
                if (!f.isEmpty()) edit->setText(f);
            });
        }
        return std::pair{row, edit};
    };
    auto [progRow, prog] = field(s.value("launch/program").toString(), true, tr("Programme à lancer"));
    auto [argsRow, args] = field(s.value("launch/arguments").toString(), false, {});
    auto [inRow, input] = field(s.value("launch/stdin").toString(), true, tr("Fichier lu comme entrée standard"));
    args->setPlaceholderText(tr("ex. : --niveau 3 \"nom avec espaces\""));
    input->setPlaceholderText(tr("facultatif : fichier lu par le programme sur son entrée standard"));
    form->addRow(tr("Programme :"), progRow);
    form->addRow(tr("Arguments :"), argsRow);
    form->addRow(tr("Entrée standard :"), inRow);
    prog->setAccessibleName(tr("Programme"));
    args->setAccessibleName(tr("Arguments"));
    input->setAccessibleName(tr("Entrée standard"));
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Ok)->setText(tr("Lancer"));
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    if (dlg.exec() != QDialog::Accepted || prog->text().trimmed().isEmpty()) return;
    s.setValue("launch/program", prog->text().trimmed());
    s.setValue("launch/arguments", args->text());
    s.setValue("launch/stdin", input->text().trimmed());
    cm::LaunchOptions options;
    for (const QString& a : QProcess::splitCommand(args->text())) options.args.push_back(a.toStdString());
    options.stdinPath = input->text().trimmed().toStdString();
    QString err;
    if (!ws_->launch(prog->text().trimmed(), &err, options)) QMessageBox::warning(this, tr("Lancer un programme"), err);
}

void MainWindow::toggleAttach()
{
    if (ws_->attached()) {
        ws_->detach();
        return;
    }
    QString err;
    if (!ws_->attach(&err)) QMessageBox::warning(this, tr("Débogueur"), err);
}

void MainWindow::startTrace()
{
    if (!ws_->stopped()) return;
    bool ok = false;
    const int count = QInputDialog::getInt(this, tr("Tracer"), tr("Nombre d'instructions à enregistrer :"), 1000, 1, 2000000, 100, &ok);
    if (!ok) return;
    const QStringList modes = {tr("Passer par-dessus les appels (call)"), tr("Entrer dans les appels du module, franchir les bibliothèques"),
                               tr("Entrer dans tous les appels")};
    const QString mode = QInputDialog::getItem(this, tr("Tracer"), tr("Appels :"), modes, QSettings().value("trace/mode", 0).toInt(), false, &ok);
    if (!ok) return;
    QSettings().setValue("trace/mode", modes.indexOf(mode));
    // Module de l'instruction courante : la trace n'en sort pas dans le deuxième mode.
    const auto mod = mode == modes.at(1) ? ws_->process().moduleAt(ws_->defaultCodeAddress()) : std::nullopt;
    ws_->debugger()->trace(count, mode == modes.front(), mod ? mod->base : 0, mod ? mod->end() : 0);
    updateActions();
}

void MainWindow::checkForUpdates(bool manual)
{
    auto* checker = new updater::Checker(this);
    connect(checker, &updater::Checker::available, this, [this, checker, manual](const updater::Release& r) {
        checker->deleteLater();
        QSettings().setValue("update/lastCheck", QDateTime::currentDateTimeUtc());
        if (!manual && QSettings().value("update/ignored").toString() == r.version) return;
        QMessageBox box(QMessageBox::Information, tr("Mise à jour"),
                        tr("DollyDbg %1 est disponible (version installée : %2).")
                            .arg(r.version, QCoreApplication::applicationVersion()),
                        QMessageBox::NoButton, this);
        box.setInformativeText(tr("« Installer » télécharge la nouvelle version, remplace celle-ci puis redémarre DollyDbg."));
        if (!r.notes.isEmpty()) box.setDetailedText(r.notes);
        auto* install = box.addButton(tr("Installer"), QMessageBox::AcceptRole);
        auto* page = box.addButton(tr("Voir la release"), QMessageBox::HelpRole);
        auto* ignore = box.addButton(tr("Ignorer cette version"), QMessageBox::DestructiveRole);
        box.addButton(tr("Plus tard"), QMessageBox::RejectRole);
        box.setDefaultButton(install);
        box.exec();
        if (box.clickedButton() == install) installUpdate(r);
        else if (box.clickedButton() == page) QDesktopServices::openUrl(QUrl(r.pageUrl));
        else if (box.clickedButton() == ignore) QSettings().setValue("update/ignored", r.version);
    });
    connect(checker, &updater::Checker::upToDate, this, [this, checker, manual](const QString& latest) {
        checker->deleteLater();
        QSettings().setValue("update/lastCheck", QDateTime::currentDateTimeUtc());
        if (manual)
            QMessageBox::information(this, tr("Mise à jour"),
                                     tr("DollyDbg est à jour (version %1, dernière publiée : %2).")
                                         .arg(QCoreApplication::applicationVersion(), latest));
    });
    connect(checker, &updater::Checker::failed, this, [this, checker, manual](const QString& error) {
        checker->deleteLater();
        if (manual) QMessageBox::warning(this, tr("Mise à jour"), tr("Impossible de vérifier les mises à jour : %1").arg(error));
    });
    checker->check();
}

void MainWindow::installUpdate(const updater::Release& release)
{
    const QString appDir = QCoreApplication::applicationDirPath();
    // Chemin pris avant le remplacement : sous Windows, celui du programme suit son renommage.
    const QString exe = QCoreApplication::applicationFilePath();
    QString error;
    // Version installée par l'installateur : le nouvel installateur, lancé en mode silencieux, attend la fermeture
    // de DollyDbg, remplace les fichiers et le relance.
    if (updater::installedBySetup() && !release.setup.url.isEmpty()) {
        const auto setup = updater::download(release, release.setup, this, &error);
        if (!setup) {
            if (!error.isEmpty()) QMessageBox::warning(this, tr("Mise à jour"), error);
            return;
        }
        if (!close()) return; // fermeture refusée (session non enregistrée…) : rien n'est installé
        if (!updater::runSetup(*setup, &error)) QMessageBox::warning(nullptr, tr("Mise à jour"), error);
        QCoreApplication::quit();
        return;
    }
    // Version portable (zip).
    {
        // Dossier en lecture seule (Program Files…) : la page de la release est proposée à la place.
        QFile probe(QDir(appDir).filePath(QStringLiteral(".dollydbg-write-test")));
        const bool writable = probe.open(QIODevice::WriteOnly);
        probe.remove();
        if (!writable) {
            if (QMessageBox::question(this, tr("Mise à jour"),
                                      tr("Le dossier de DollyDbg (%1) est en lecture seule : la mise à jour ne peut pas "
                                         "l'installer. Ouvrir la page de téléchargement ?")
                                          .arg(QDir::toNativeSeparators(appDir))) == QMessageBox::Yes)
                QDesktopServices::openUrl(QUrl(release.pageUrl));
            return;
        }
    }
    const auto zip = updater::download(release, release.zip, this, &error);
    const auto extracted = zip ? updater::extract(*zip, this, &error) : std::nullopt;
    if (!extracted) {
        if (!error.isEmpty()) QMessageBox::warning(this, tr("Mise à jour"), error);
        return;
    }
    if (!updater::replaceInstallation(*extracted, appDir, &error)) {
        QMessageBox::warning(this, tr("Mise à jour"), tr("Installation annulée, rien n'a été modifié : %1").arg(error));
        return;
    }
    QDir(updater::workDirectory()).removeRecursively();
    // Les nouveaux fichiers sont en place ; l'ancien programme continue jusqu'à sa fermeture.
    if (!close()) {
        QMessageBox::information(this, tr("Mise à jour"),
                                 tr("DollyDbg %1 est installé : il sera utilisé au prochain démarrage.").arg(release.version));
        return;
    }
    QProcess::startDetached(exe, {}, appDir);
    QCoreApplication::quit();
}

void MainWindow::changeEvent(QEvent* e)
{
    if (e->type() == QEvent::WindowStateChange && titleBar_) titleBar_->windowStateChanged();
    QMainWindow::changeEvent(e);
}

// Les bords de la fenêtre sans cadre la redimensionnent : filtre posé sur sa QWindow, qui n'existe qu'une fois montrée.
void MainWindow::showEvent(QShowEvent* e)
{
    QMainWindow::showEvent(e);
    if (!edgesInstalled_ && windowHandle()) {
        windowHandle()->installEventFilter(new FrameEdges(this));
        edgesInstalled_ = true;
    }
}

void MainWindow::closeEvent(QCloseEvent* e)
{
    auto* console = qobject_cast<ConsoleTool*>(toolWidget("console"));
    if ((console && !console->confirmClose()) || !maybeSave() || !HexHub::of(*ws_)->confirmCloseAll(this)) {
        e->ignore();
        return;
    }
    flushFloatingContainers();
    pageStates_[page_] = dm_->saveState(LayoutVersion);
    QSettings s;
    s.setValue("window/geometry", saveGeometry());
    s.setValue("layout/version", LayoutVersion);
    s.setValue("layout/page", int(page_));
    for (int p = 0; p < PageCount; ++p) s.setValue(pageKey(p), pageStates_[p]);
    ws_->closeProcess(); // programme lancé ici : terminé ; processus attaché : détaché, il continue
    QMainWindow::closeEvent(e);
}

// ------------------------------------------------------------------ triche

void MainWindow::openHexFile(const QString& path, bool exploreElf)
{
    QString err;
    auto* hub = HexHub::of(*ws_);
    if (auto* doc = hub->openFile(path, &err)) {
        if (exploreElf) emit hub->exploreElfRequested(doc);
    } else QMessageBox::warning(this, tr("Ouvrir dans l'éditeur hexa"), QStringLiteral("%1\n\n%2").arg(path, err));
}

bool MainWindow::requireProcess()
{
    if (ws_->isOpen()) return true;
    QMessageBox::information(this, QStringLiteral("DollyDbg"), tr("Ouvrez d'abord un processus."));
    return false;
}

void MainWindow::newTable()
{
    if (!maybeSave()) return;
    auto* table = ws_->table();
    QList<int> all;
    for (int i = 0; i < table->rowCount(); ++i) all << i;
    table->removeEntries(all);
    table->processName = ws_->isOpen() ? QString::fromStdString(ws_->process().name()) : QString();
    tablePath_.clear();
    tableModified_ = false;
    updateActions();
}

void MainWindow::loadTableDialog()
{
    if (!maybeSave()) return;
    const QString path = QFileDialog::getOpenFileName(this, tr("Ouvrir une table"), QSettings().value("lastTableDir").toString(),
                                                      tr("Tables (*.cmt *.ct);;Table de triche (*.cmt);;Table Cheat Engine (*.ct)"));
    if (!path.isEmpty()) openTable(path);
}

void MainWindow::runStartupScripts(const QStringList& files)
{
    emit ws_->startupScriptsRequested(files);
}

bool MainWindow::openTable(const QString& path)
{
    auto* table = ws_->table();
    QString err;
    if (!table->load(path, &err)) {
        QMessageBox::warning(this, tr("Ouvrir une table"), err);
        return false;
    }
    QSettings().setValue("lastTableDir", QFileInfo(path).absolutePath());
    const bool imported = path.endsWith(".ct", Qt::CaseInsensitive); // table Cheat Engine : à enregistrer en .cmt
    tablePath_ = imported ? QString() : path;
    tableModified_ = imported;
    showDock("cheattable");
    ws_->log(tr("%1 entrée(s) chargée(s).").arg(table->rowCount()));
    if (!ws_->isOpen() && !table->processName.isEmpty())
        if (auto pid = Process::findByName(table->processName.toStdString()))
            if (QMessageBox::question(this, tr("Table"), tr("Le processus « %1 » est en cours d'exécution. S'y attacher ?").arg(table->processName)) ==
                QMessageBox::Yes) {
                QString e;
                if (!ws_->openProcess(*pid, false, &e)) QMessageBox::warning(this, tr("Ouvrir un processus"), e);
            }
    updateActions();
    return true;
}

bool MainWindow::saveTable(bool saveAs)
{
    auto* table = ws_->table();
    QString path = tablePath_;
    if (saveAs || path.isEmpty()) {
        const QString suggested = QSettings().value("lastTableDir").toString() + "/" +
                                  (table->processName.isEmpty() ? QStringLiteral("table") : QFileInfo(table->processName).baseName()) + ".cmt";
        path = QFileDialog::getSaveFileName(this, tr("Enregistrer la table"), suggested, tr("Table de triche (*.cmt)"));
        if (path.isEmpty()) return false;
        if (!path.endsWith(".cmt")) path += ".cmt";
    }
    QString err;
    if (!table->save(path, &err)) {
        QMessageBox::warning(this, tr("Enregistrer la table"), err);
        return false;
    }
    QSettings().setValue("lastTableDir", QFileInfo(path).absolutePath());
    tablePath_ = path;
    tableModified_ = false;
    ws_->log(tr("Table enregistrée : %1").arg(path));
    updateActions();
    return true;
}

void MainWindow::updateSaveShortcut(QWidget* focus)
{
    bool hex = false;
    for (const char* id : {"hexfiles", "inspector", "templates", "bookmarks", "hexsearch", "hexinfo", "hexcompare", "hexreport"}) {
        const QWidget* w = contents_.value(QString::fromLatin1(id));
        if (focus && w && (w == focus || w->isAncestorOf(focus))) hex = true;
    }
    saveHexAct_->setShortcut(hex ? QKeySequence(QKeySequence::Save) : QKeySequence());
    saveTableAct_->setShortcut(hex ? QKeySequence() : QKeySequence(QKeySequence::Save));
}

bool MainWindow::maybeSave()
{
    if (!tableModified_ || ws_->table()->rowCount() == 0) return true;
    const auto r = QMessageBox::question(this, tr("Table modifiée"), tr("Enregistrer les modifications de la table ?"),
                                         QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel);
    if (r == QMessageBox::Cancel) return false;
    if (r == QMessageBox::Save) return saveTable(false);
    return true;
}

void MainWindow::openPointerScan(uint64_t target)
{
    if (!requireProcess()) return;
    if (!pointerDlg_) {
        pointerDlg_ = new PointerScanDialog(ws_->process(), this);
        pointerDlg_->setAttribute(Qt::WA_DeleteOnClose);
        connect(pointerDlg_, &PointerScanDialog::addToTable, this,
                [this](const QString& d, const QString& expr) { ws_->addEntry(d, expr, ValueType::Int32); });
    }
    if (target) pointerDlg_->setTarget(target);
    pointerDlg_->show();
    pointerDlg_->raise();
}

void MainWindow::openWatch(uint64_t address, int size, WatchKind kind)
{
    if (!requireProcess()) return;
    auto* dlg = new WatchDialog(ws_->process(), address, size, kind, this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    connect(dlg, &WatchDialog::showDisassembly, ws_, &Workspace::codeRequested);
    connect(dlg, &WatchDialog::addScript, ws_, &Workspace::addScript);
    connect(dlg, &WatchDialog::registersSeen, ws_, &Workspace::registersSeen);
    connect(ws_, &Workspace::aboutToCloseProcess, dlg, &QWidget::close);
    dlg->show();
}

void MainWindow::openStructure(const QString& expression)
{
    if (!requireProcess()) return;
    auto* dlg = new StructureDialog(ws_->process(), expression, this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    connect(dlg, &StructureDialog::addToTable, ws_,
            [this](const QString& d, const QString& e, ValueType t, int len) { ws_->addEntry(d, e, t, len); });
    connect(dlg, &StructureDialog::showInHex, ws_, &Workspace::dataRequested);
    connect(dlg, &StructureDialog::showInDisassembler, ws_, &Workspace::codeRequested);
    connect(ws_, &Workspace::aboutToCloseProcess, dlg, &QWidget::close);
    dlg->show();
}

void MainWindow::openRegions()
{
    if (!requireProcess()) return;
    auto* dlg = new RegionsDialog(ws_->process(), this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    connect(dlg, &RegionsDialog::showInHex, ws_, &Workspace::dataRequested);
    connect(dlg, &RegionsDialog::showInDisassembler, ws_, &Workspace::codeRequested);
    connect(dlg, &RegionsDialog::dissect, this, [this](uint64_t a) { openStructure(QString::fromStdString(hexAddress(a))); });
    connect(ws_, &Workspace::aboutToCloseProcess, dlg, &QWidget::close);
    dlg->show();
}

void MainWindow::generateTrainer()
{
    auto* table = ws_->table();
    if (table->rowCount() == 0) {
        QMessageBox::information(this, tr("Trainer"),
                                 tr("La table est vide : ajoutez d'abord des adresses (idéalement des pointeurs "
                                    "statiques ou des scripts AOB, qui restent valides après un redémarrage du jeu)."));
        return;
    }
    table->refresh();
    const QString name = ws_->isOpen() ? QString::fromStdString(ws_->process().name()) : table->processName;
    TrainerDialog dlg(table->entries(), name, this);
    dlg.exec();
}

void MainWindow::showPluginsDialog()
{
    QString html = tr("<p>Dossiers cherchés :</p><ul>");
    for (const QString& d : plugins::searchPaths()) html += QStringLiteral("<li><code>%1</code></li>").arg(d.toHtmlEscaped());
    html += QStringLiteral("</ul>");
    if (plugins::loaded().isEmpty()) html += tr("<p>Aucun greffon trouvé.</p>");
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Greffons"));
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(new QLabel(tr("Cochez les greffons à charger au prochain lancement :"), &dialog));
    auto* list = new QListWidget(&dialog);
    for (const PluginRecord& r : plugins::loaded()) {
        auto* item = new QListWidgetItem(r.name.isEmpty() ? QFileInfo(r.file).fileName() : r.name, list);
        item->setData(Qt::UserRole, r.file);
        item->setCheckState(r.disabled ? Qt::Unchecked : Qt::Checked);
        QString detail;
        if (r.error.isEmpty() && !r.disabled)
            detail = tr("%1 %2 — %3\nOutils : %4").arg(r.name, r.version, r.description,
                                                        r.tools.isEmpty() ? tr("aucun") : r.tools.join(QStringLiteral(", ")));
        else if (r.disabled)
            detail = tr("désactivé");
        else
            detail = tr("non chargé : %1").arg(r.error);
        item->setToolTip(detail);
    }
    layout->addWidget(list, 1);
    auto* paths = new QLabel(html + QStringLiteral("</ul>"), &dialog);
    paths->setTextFormat(Qt::RichText);
    paths->setWordWrap(true);
    layout->addWidget(paths);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() == QDialog::Accepted) {
        for (int i = 0; i < list->count(); ++i) {
            const auto* item = list->item(i);
            plugins::setPluginEnabled(item->data(Qt::UserRole).toString(), item->checkState() == Qt::Checked);
        }
        QMessageBox::information(this, tr("Greffons"), tr("Les changements seront appliqués au prochain lancement."));
    }
}
