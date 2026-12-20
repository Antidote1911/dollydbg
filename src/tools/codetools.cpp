#include "codetools.h"

#include "analysis.hpp"
#include "analysistools.h"
#include "callarguments.h"
#include "callstack.hpp"

#include "debugger.hpp"
#include "debuggerpanels.h"
#include "disasmtools.h"
#include "disasmview.h"
#include "modulebar.h"
#include "expression.hpp"
#include "process.hpp"
#include "sourcelines.hpp"
#include "symbols.hpp"
#include "theme.h"
#include "types.hpp"
#include "workspace.h"

#include <QFontInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QStackedWidget>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>

using namespace cm;

namespace {
// Bandeau en tête d'une vue : champ « Aller à » et boutons.
QWidget* strip(QLineEdit*& edit, const QString& placeholder, QHBoxLayout** layoutOut = nullptr)
{
    auto* w = new QWidget;
    w->setObjectName("ToolBarStrip");
    w->setAttribute(Qt::WA_StyledBackground);
    auto* l = new QHBoxLayout(w);
    l->setContentsMargins(6, 4, 6, 4);
    l->setSpacing(4);
    edit = new QLineEdit;
    edit->setPlaceholderText(placeholder);
    edit->setAccessibleName(QObject::tr("Adresse"));
    edit->setClearButtonEnabled(true);
    l->addWidget(edit, 1);
    if (layoutOut) *layoutOut = l;
    return w;
}

std::optional<uint64_t> evaluate(QWidget* parent, Workspace& ws, const QString& text, uint64_t near)
{
    std::string err;
    auto a = evaluateAddressNear(ws.process(), text.toStdString(), near, &err);
    if (!a) QMessageBox::warning(parent, QObject::tr("Adresse"), QString::fromStdString(err));
    return a;
}
} // namespace

// ====================================================================== CPU

CpuTool::CpuTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    QHBoxLayout* bar = nullptr;
    lay->addWidget(strip(goto_, tr("Aller à : adresse, +décalage, module+décalage, symbole, [[base]+10]…"), &bar));
    auto* backBtn = new QToolButton;
    backBtn->setText(QStringLiteral("←"));
    backBtn->setObjectName(QStringLiteral("cpuBack"));
    backBtn->setToolTip(tr("Revenir (Retour arrière, Alt+Gauche)"));
    auto* forwardBtn = new QToolButton;
    forwardBtn->setText(QStringLiteral("→"));
    forwardBtn->setObjectName(QStringLiteral("cpuForward"));
    forwardBtn->setToolTip(tr("Avancer (Alt+Droite)"));
    auto* placesBtn = new QToolButton;
    placesBtn->setArrowType(Qt::DownArrow);
    placesBtn->setToolTip(tr("Endroits visités"));
    placesBtn->setObjectName(QStringLiteral("cpuPlaces"));
    placesBtn->setPopupMode(QToolButton::InstantPopup);
    auto* places = new QMenu(placesBtn);
    placesBtn->setMenu(places);
    connect(places, &QMenu::aboutToShow, this, [this, places] { fillPlaces(places); });
    for (QToolButton* b : {backBtn, forwardBtn, placesBtn}) {
        b->setAccessibleName(b->toolTip());
        b->setFocusPolicy(Qt::StrongFocus);
    }
    bar->insertWidget(0, backBtn);
    bar->insertWidget(1, forwardBtn);
    bar->insertWidget(2, placesBtn);
    auto* ipBtn = theme::iconButton("setIp", tr("Aller à l'instruction courante (rip)"));
    bar->addWidget(ipBtn);

    view_ = new DisasmView(ws.process(), ws.symbols());
    view_->setAccessibleName(tr("Désassembleur"));
    view_->setTable(ws.table());
    view_->setDebugger(ws.debugger());
    view_->setPatchMap(ws.patches());
    view_->setAnalysisProvider([&ws](uint64_t a) { return ws.analysis(a); });
    view_->setCallProvider([this](const Instruction& ins) { return currentCall(ins); });
    auto updatePlaces = [this, backBtn, forwardBtn, placesBtn] {
        backBtn->setEnabled(view_->place() > 0);
        forwardBtn->setEnabled(view_->place() >= 0 && view_->place() + 1 < static_cast<int>(view_->places().size()));
        placesBtn->setEnabled(!view_->places().empty());
    };
    connect(view_, &DisasmView::placesChanged, this, updatePlaces);
    updatePlaces();
    connect(forwardBtn, &QToolButton::clicked, view_, &DisasmView::forward);
    view_->setSourceProvider([&ws](uint64_t a) -> QString {
        auto* src = ws.isOpen() ? ws.sources() : nullptr;
        auto line = src ? src->lineAt(a) : std::nullopt;
        if (!line || !line->statementStart) return {};
        const QString file = QString::fromStdString(line->file).section(QLatin1Char('/'), -1);
        QString text = QString::fromStdString(src->sourceText(*line).value_or(std::string())).trimmed();
        if (text.size() > 60) text = text.left(59) + QChar(0x2026);
        return QStringLiteral("%1:%2%3").arg(file).arg(line->line).arg(text.isEmpty() ? QString() : QStringLiteral("  ") + text);
    });

    // Bandeau d'erreur.
    fault_ = new QFrame;
    fault_->setObjectName(QStringLiteral("faultBanner"));
    fault_->setStyleSheet(QStringLiteral("#faultBanner { background: %1; border: none; border-left: 4px solid %2; border-bottom: 1px solid %3; }")
                              .arg(theme::surfaces().Raised.name(), theme::Bad.name(), theme::surfaces().Border.name()));
    auto* faultLay = new QHBoxLayout(fault_);
    faultLay->setContentsMargins(10, 6, 8, 6);
    faultLay->setSpacing(8);
    faultText_ = new QLabel;
    faultText_->setObjectName(QStringLiteral("faultText"));
    faultText_->setTextFormat(Qt::RichText);
    faultText_->setWordWrap(true);
    faultText_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    faultLay->addWidget(faultText_, 1);
    faultGoto_ = new QPushButton;
    faultGoto_->setObjectName(QStringLiteral("faultGoto"));
    faultLay->addWidget(faultGoto_);
    auto* faultStack = new QPushButton(tr("Pile d'appels"));
    faultLay->addWidget(faultStack);
    fault_->hide();
    lay->addWidget(fault_);
    connect(faultGoto_, &QPushButton::clicked, this, [this] { emit ws_.codeRequested(faultOrigin_); });
    connect(faultStack, &QPushButton::clicked, this, [this] { emit ws_.toolRequested(QStringLiteral("callstack")); });
    connect(&ws, &Workspace::debugEvent, this, [this](const StopEvent& e) { stop_ = e; });
    connect(&ws, &Workspace::stopStateChanged, this, [this] { updateFault(); });
    connect(&ws, &Workspace::debugStateChanged, this, [this] {
        if (!ws_.stopped()) updateFault();
    });
    connect(&ws, &Workspace::analysisFinished, this, [this] { updateFault(); }); // nom de la fonction trouvée

    // Accueil : rien d'ouvert.
    auto* welcome = new QWidget;
    welcome->setObjectName(QStringLiteral("cpuWelcome"));
    auto* welcomeLay = new QVBoxLayout(welcome);
    welcomeLay->setSpacing(12);
    auto* title = new QLabel(tr("Aucun processus ouvert"));
    title->setAlignment(Qt::AlignCenter);
    title->setStyleSheet(QStringLiteral("font-size: %1px; font-weight: 600;").arg(QFontInfo(title->font()).pixelSize() * 3 / 2));
    auto* hint = new QLabel(tr("Le code, les registres et la pile s'affichent ici dès qu'un programme est ouvert."));
    hint->setAlignment(Qt::AlignCenter);
    hint->setWordWrap(true);
    hint->setStyleSheet(QStringLiteral("color: %1;").arg(theme::surfaces().TextDim.name()));
    auto* launch = new QPushButton(theme::icon("launch"), tr("Lancer un programme…"));
    launch->setObjectName(QStringLiteral("welcomeLaunch"));
    launch->setToolTip(tr("Démarre un programme et s'arrête à son point d'entrée."));
    auto* open = new QPushButton(theme::icon("process"), tr("Ouvrir un processus…"));
    open->setObjectName(QStringLiteral("welcomeOpen"));
    open->setToolTip(tr("S'attache à un programme déjà en cours d'exécution."));
    auto* buttons = new QHBoxLayout;
    buttons->addStretch();
    buttons->addWidget(launch);
    buttons->addWidget(open);
    buttons->addStretch();
    welcomeLay->addStretch();
    welcomeLay->addWidget(title);
    welcomeLay->addWidget(hint);
    welcomeLay->addLayout(buttons);
    welcomeLay->addStretch();
    connect(launch, &QPushButton::clicked, &ws, &Workspace::launchProgramRequested);
    connect(open, &QPushButton::clicked, &ws, &Workspace::openProcessRequested);

    lay->addWidget(new ModuleBar(ws, *view_));
    pages_ = new QStackedWidget;
    pages_->addWidget(view_);
    pages_->addWidget(welcome);
    lay->addWidget(pages_, 1);
    updateWelcome();
    // Noms et arguments de l'appel courant : à recalculer.
    auto forgetCall = [this] {
        call_.reset();
        view_->viewport()->update();
    };
    connect(&ws, &Workspace::stopStateChanged, this, forgetCall);
    connect(&ws, &Workspace::analysisFinished, this, forgetCall);
    connect(view_, &DisasmView::analyzeRequested, &ws, [&ws](uint64_t a) { ws.analyze(a); });
    connect(view_, &DisasmView::callTreeRequested, &ws, &Workspace::callTreeRequested);
    connect(view_, &DisasmView::graphRequested, &ws, &Workspace::graphRequested);
    connect(view_, &DisasmView::labRequested, &ws, &Workspace::labRequested);
    connect(view_, &DisasmView::labStopRequested, &ws, &Workspace::labStopRequested);
    connect(view_, &DisasmView::hiddenTextsRequested, this, [this](uint64_t a) {
        const auto analysis = ws_.analysis(a);
        const AnalyzedFunction* f = analysis ? analysis->functionAt(a) : nullptr;
        if (f) ws_.findHiddenTexts(a, f->start);
        else needAnalysis(a);
    });
    view_->setVisitedCode(&ws.visitedCode());
    connect(view_, &DisasmView::clearVisitedCodeRequested, &ws, &Workspace::clearVisitedCode);
    connect(&ws, &Workspace::visitedCodeChanged, view_->viewport(), qOverload<>(&QWidget::update));
    view_->setLabMarks(&ws.labMarks());
    connect(view_, &DisasmView::clearLabMarksRequested, &ws, [&ws] { ws.setLabMarks({}); });
    connect(&ws, &Workspace::labMarksChanged, view_->viewport(), qOverload<>(&QWidget::update));
    connect(view_, &DisasmView::fieldAccesses, this, [this](uint64_t a, int64_t disp, uint8_t size) {
        if (!analysisqueries::fieldAccesses(ws_, a, disp, size)) needAnalysis(a);
    });
    connect(view_, &DisasmView::searchInFunction, this, [this](uint64_t a, const QString& text) {
        if (!analysisqueries::searchInFunction(ws_, a, text)) needAnalysis(a);
    });

    connect(goto_, &QLineEdit::returnPressed, this, [this] { gotoExpression(); });
    connect(backBtn, &QToolButton::clicked, view_, &DisasmView::back);
    connect(ipBtn, &QToolButton::clicked, this, [this] {
        if (uint64_t a = ws_.defaultCodeAddress()) view_->navigateTo(a);
    });
    connect(view_, &DisasmView::selectionChanged, this, [this](uint64_t a) { ws_.setCodeCursor(a); });
    connect(view_, &DisasmView::followInHex, &ws, &Workspace::dataRequested);
    connect(view_, &DisasmView::addScript, &ws, &Workspace::addScript);
    connect(view_, &DisasmView::watch, &ws, &Workspace::watchRequested);
    connect(view_, &DisasmView::patchesChanged, &ws, &Workspace::notifyPatchesChanged);
    connect(view_, &DisasmView::restoreRequested, this, [this](uint64_t a) {
        QString error;
        if (!ws_.restorePatch(a, &error) && !error.isEmpty()) QMessageBox::warning(this, tr("Restaurer le code d'origine"), error);
    });
    connect(&ws, &Workspace::patchesChanged, view_->viewport(), qOverload<>(&QWidget::update));
    connect(&ws, &Workspace::labelsChanged, this, forgetCall);
    connect(view_, &DisasmView::labelRequested, this, [this](uint64_t a) {
        if (!ws_.isOpen()) return;
        bool ok = false;
        const QString name = QInputDialog::getText(this, tr("Étiquette"),
                                                   tr("Nom pour %1 (vide pour retirer l'étiquette) :")
                                                       .arg(QString::fromStdString(ws_.process().describeAddress(a))),
                                                   QLineEdit::Normal, ws_.labelAt(a), &ok);
        if (ok) ws_.setLabel(a, name);
    });
    connect(&ws, &Workspace::codeRequested, this, [this](uint64_t a) {
        view_->navigateTo(a);
        view_->setFocus();
    });
    connect(&ws, &Workspace::codeRevealRequested, view_, &DisasmView::reveal);
    connect(view_, &DisasmView::watchExpression, this, [this](const QString& expression, int type) {
        ws_.addWatch(expression, type);
        emit ws_.toolRequested(QStringLiteral("watches"));
    });
    connect(view_, &DisasmView::decompileRequested, this, [this] { emit ws_.toolRequested(QStringLiteral("decompiler")); });
    connect(&ws, &Workspace::processChanged, this, [this] {
        updateWelcome();
        updateFault();
        view_->forgetPlaces();
        if (ws_.isOpen()) view_->setAddress(ws_.defaultCodeAddress());
        else view_->viewport()->update();
    });
    connect(&ws, &Workspace::stopStateChanged, this, [this](bool, bool followIp) { onDebugEvent(followIp); });
    connect(&ws, &Workspace::breakpointsChanged, view_->viewport(), qOverload<>(&QWidget::update));
    connect(&ws, &Workspace::registersSeen, view_, &DisasmView::setLastRegisters);

    // Points d'arrêt.
    connect(view_, &DisasmView::toggleBreakpoint, &ws, &Workspace::toggleBreakpoint);
    connect(view_, &DisasmView::hardwareBreakpoint, this, [this](uint64_t a) { ws_.addBreakpoint(a, WatchKind::Execute, 1, true); });
    connect(view_, &DisasmView::conditionalBreakpoint, this, [this](uint64_t a) {
        bool ok = false;
        const QString cond = QInputDialog::getText(this, tr("Point d'arrêt conditionnel"),
                                                   tr("S'arrêter seulement si (ex. : rax == 0 && [rbx+10] > 64) :"),
                                                   QLineEdit::Normal, QString(), &ok);
        if (!ok || cond.trimmed().isEmpty()) return;
        auto* dbg = ws_.debugger();
        int id = dbg->breakpointAt(a);
        if (!id) {
            if (!ws_.addBreakpoint(a, WatchKind::Execute, 1, false)) return;
            id = dbg->breakpointAt(a);
        }
        std::string err;
        if (!dbg->setBreakpointCondition(id, cond.trimmed().toStdString(), &err))
            QMessageBox::warning(this, tr("Point d'arrêt"), QString::fromStdString(err));
        emit ws_.breakpointsChanged();
    });
    connect(view_, &DisasmView::logBreakpoint, this, [this](uint64_t a, const QString& suggestion) {
        auto* dbg = ws_.debugger();
        QString current = suggestion;
        for (const auto& b : dbg->breakpoints())
            if (b.address == a && !b.logMessage.empty()) current = QString::fromStdString(b.logMessage);
        bool ok = false;
        const QString message = QInputDialog::getText(this, tr("Point d'arrêt journal"),
                                                      tr("Texte ajouté au journal à chaque passage, sans arrêter le programme.\n"
                                                         "{rax}, {[rbp-8]} : valeurs en hexadécimal ; :d décimal, :1 octet, :s chaîne ; {hits} : passages."),
                                                      QLineEdit::Normal, current, &ok);
        if (!ok || message.trimmed().isEmpty()) return;
        int id = dbg->breakpointAt(a);
        if (!id) {
            if (!ws_.addBreakpoint(a, WatchKind::Execute, 1, false)) return;
            id = dbg->breakpointAt(a);
        }
        dbg->setBreakpointLogMessage(id, message.trimmed().toStdString());
        emit ws_.breakpointsChanged();
    });
    connect(view_, &DisasmView::changeRegisters, this, [this](uint64_t a) {
        bool ok = false;
        const QString assign = QInputDialog::getText(this, tr("Modifier les registres à cet endroit"),
                                                     tr("Affectations séparées par « ; » (ex. : rax = 0 ; rcx = [rbx+8]) :"),
                                                     QLineEdit::Normal, QString(), &ok);
        if (!ok || assign.trimmed().isEmpty()) return;
        auto* dbg = ws_.debugger();
        int id = dbg->breakpointAt(a);
        if (!id) {
            if (!ws_.addBreakpoint(a, WatchKind::Execute, 1, false)) return;
            id = dbg->breakpointAt(a);
        }
        std::string err;
        if (!dbg->setBreakpointAssignments(id, assign.trimmed().toStdString(), &err))
            QMessageBox::warning(this, tr("Point d'arrêt"), QString::fromStdString(err));
        emit ws_.breakpointsChanged();
    });
    connect(view_, &DisasmView::runToCursor, this, [this](uint64_t a) {
        if (ws_.stopped()) ws_.debugger()->runTo(a);
        emit ws_.debugStateChanged();
    });
    connect(view_, &DisasmView::setInstructionPointer, this, [this](uint64_t a) {
        if (!ws_.stopped()) return;
        auto* dbg = ws_.debugger();
        auto r = dbg->registers(dbg->currentThread());
        if (!r) return;
        r->rip = a;
        std::string err;
        if (!dbg->setRegisters(dbg->currentThread(), *r, &err)) QMessageBox::warning(this, tr("Débogueur"), QString::fromStdString(err));
        ws_.refreshStopState();
    });

    // Références, recherche, adresses visées.
    auto moduleOf = [this](uint64_t address) -> std::optional<std::string> {
        if (auto m = ws_.process().moduleAt(address)) return m->name;
        QMessageBox::information(this, tr("Désassembleur"), tr("Cette adresse n'appartient à aucun module."));
        return std::nullopt;
    };
    auto openResults = [this](SweepResultsDialog* dlg) {
        connect(dlg, &SweepResultsDialog::gotoAddress, &ws_, &Workspace::codeRequested);
        dlg->show();
    };
    connect(view_, &DisasmView::findReferences, this, [this, moduleOf, openResults](uint64_t target) {
        // Index de l'analyse : instantané. Sinon, parcours du module en arrière-plan.
        if (analysisqueries::references(ws_, target)) return;
        auto mod = moduleOf(target);
        if (!mod) return;
        openResults(new SweepResultsDialog(
            ws_.process(), ws_.symbols(), tr("Références à %1").arg(QString::fromStdString(ws_.process().describeAddress(target))),
            *mod, [target, is64 = ws_.process().codeIs64(target)](const Instruction& i) { return i.target == target || i.fixedAddress(is64) == target; }, this));
    });
    connect(view_, &DisasmView::searchInstructions, this, [this, moduleOf, openResults](uint64_t near, const QString& text) {
        auto mod = moduleOf(near);
        if (!mod) return;
        auto squeeze = [](std::string s) {
            s.erase(std::remove(s.begin(), s.end(), ' '), s.end());
            return toLower(s);
        };
        const std::string needle = squeeze(text.toStdString());
        openResults(new SweepResultsDialog(ws_.process(), ws_.symbols(), tr("Recherche : %1").arg(text), *mod,
                                           [needle, squeeze](const Instruction& i) { return squeeze(i.text()).find(needle) != std::string::npos; },
                                           this));
    });
    connect(view_, &DisasmView::accessList, this, [this](const Instruction& ins) {
        auto* dlg = new AccessListDialog(ws_.process(), ins, this);
        connect(dlg, &AccessListDialog::showInHex, &ws_, &Workspace::dataRequested);
        connect(dlg, &AccessListDialog::addToTable, &ws_, [this](uint64_t a, ValueType t) {
            ws_.addEntry(tr("Sans description"), QString::fromStdString(hexAddress(a)), t);
        });
        connect(dlg, &AccessListDialog::registersSeen, &ws_, &Workspace::registersSeen);
        dlg->show();
    });
}

void CpuTool::needAnalysis(uint64_t address)
{
    if (!ws_.process().moduleAt(address)) {
        QMessageBox::information(this, tr("Analyse"), tr("Cette adresse n'appartient à aucun module."));
        return;
    }
    if (QMessageBox::question(this, tr("Analyse"),
                              tr("Le module n'est pas encore analysé. L'analyser maintenant ?\n"
                                 "(quelques secondes ; relancez ensuite la recherche)"))
        == QMessageBox::Yes)
        ws_.analyze(address);
}

void CpuTool::gotoExpression()
{
    if (auto a = evaluate(this, ws_, goto_->text(), view_->selection())) view_->navigateTo(*a);
}

void CpuTool::fillPlaces(QMenu* menu)
{
    menu->clear();
    const auto& places = view_->places();
    for (int i = static_cast<int>(places.size()) - 1; i >= 0; --i) {
        const uint64_t a = places[static_cast<size_t>(i)].address;
        const std::string name = symbolicName(ws_.symbols(), ws_.analysis(a).get(), a);
        QAction* action = menu->addAction(QStringLiteral("%1    %2").arg(
            QString::fromStdString(hexAddress(a)), QString::fromStdString(name.empty() ? ws_.process().describeAddress(a) : name)));
        action->setCheckable(true);
        action->setChecked(i == view_->place());
        connect(action, &QAction::triggered, view_, [this, i] { view_->showPlace(i); });
    }
}

QString CpuTool::currentCall(const Instruction& ins)
{
    if (call_ && call_->first == ins.address) return call_->second;
    QString text;
    auto* dbg = ws_.debugger();
    if (const auto regs = dbg->registers(dbg->currentThread())) {
        const XmmRegisters xmm = dbg->xmm(dbg->currentThread());
        const auto analysis = ws_.analysis(ins.address);
        text = describeCall({ws_.process(), ws_.symbols(), analysis.get(), ws_.sources(), *regs, &xmm}, ins);
    }
    call_ = {ins.address, text};
    return text;
}

void CpuTool::updateWelcome() { pages_->setCurrentIndex(ws_.isOpen() ? 0 : 1); }

QString CpuTool::functionAt(uint64_t address) const
{
    if (auto s = ws_.symbols()->lookup(address)) return QString::fromStdString(s->shortName);
    if (auto an = ws_.analysis(address))
        if (auto* f = an->functionAt(address)) return QString::fromStdString(f->displayName());
    return QString::fromStdString(ws_.process().describeAddress(address));
}

void CpuTool::updateFault()
{
    const bool show = stop_ && stop_->reason == StopReason::Signal && ws_.isOpen() && ws_.stopped();
    fault_->setVisible(show);
    if (!show) return;

    QString detail;
    if (stop_->hasMemoryFaultAddress()) {
        detail = tr("Adresse fautive : %1").arg(QString::fromStdString(hexAddress(stop_->faultAddress)));
        if (stop_->faultAddress < 0x10000) detail += tr(" (pointeur nul)");
        detail += QStringLiteral(" · ");
    }
    const auto main = ws_.process().mainModule();
    const auto at = ws_.process().moduleAt(stop_->address);
    QString place = functionAt(stop_->address);
    if (at && !place.startsWith(QString::fromStdString(at->name))) place += QStringLiteral(" (%1)").arg(QString::fromStdString(at->name));
    detail += tr("dans %1").arg(place);

    // Faute dans une bibliothèque : la cause est presque toujours chez l'appelant, dans le programme lui-même.
    faultOrigin_ = 0;
    if (main && !(at && at->base == main->base))
        if (auto r = ws_.debugger()->registers(stop_->threadId))
            for (const CallFrame& f : callStack(ws_.process(), ws_.symbols(), *r)) {
                const auto m = ws_.process().moduleAt(f.address);
                if (!m || m->base != main->base) continue;
                faultOrigin_ = f.callSite ? f.callSite : f.address;
                break;
            }
    faultGoto_->setVisible(faultOrigin_ != 0);
    if (faultOrigin_) {
        const QString name = functionAt(faultOrigin_);
        detail += tr(", appelée depuis %1").arg(name);
        faultGoto_->setText(tr("Aller à %1").arg(name.size() > 32 ? name.left(31) + QChar(0x2026) : name));
        faultGoto_->setToolTip(tr("Montre l'appel fautif dans le code du programme."));
    }
    const QString cause = stop_->message.empty() ? tr("Signal reçu") : QString::fromStdString(stop_->message);
    faultText_->setText(QStringLiteral("<b>%1</b><br><span style=\"color:%2\">%3</span>")
                            .arg(cause.toHtmlEscaped(), theme::surfaces().TextDim.name(), detail.toHtmlEscaped()));
}

void CpuTool::onDebugEvent(bool followIp)
{
    if (followIp && ws_.stopped())
        if (auto r = ws_.debugger()->registers(ws_.debugger()->currentThread())) view_->reveal(r->rip);
    view_->viewport()->update();
}
