#include "labtool.h"
#include "crack.h"

#include "analysis.hpp"
#include "debugger.hpp"
#include "decompilerfacts.h"
#include "process.hpp"
#include "quickdecompiler.h"
#include "symbols.hpp"
#include "theme.h"
#include "workspace.h"

#include <QApplication>
#include <QButtonGroup>
#include <QClipboard>
#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPointer>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QSet>
#include <QSpinBox>
#include <QStackedWidget>
#include <QTableWidget>
#include <QToolButton>
#include <QVBoxLayout>
#include <QtConcurrent>

#include <algorithm>
#include <memory>

using namespace cm;

namespace {

constexpr int AddressRole = Qt::UserRole + 1;
constexpr int DataRole = Qt::UserRole + 2; // l'adresse désigne des données, pas du code
enum ValueKind { KindText, KindHex, KindNumber, KindTextZero, KindInt8, KindInt16, KindInt32, KindInt64, KindAddress, KindOutput };

QString hexa(uint64_t v) { return QStringLiteral("0x") + QString::number(v, 16).toUpper(); }

// Caractère imprimable, sinon son code.
QString byteText(uint8_t b)
{
    const QString code = QString::number(b, 16).toUpper().rightJustified(2, QLatin1Char('0'));
    return b > 32 && b < 127 ? QStringLiteral("%1  %2").arg(code, QChar::fromLatin1(char(b))) : code;
}

QLabel* note(const QString& text)
{
    auto* l = new QLabel(text);
    l->setObjectName("Dim");
    l->setWordWrap(true);
    return l;
}

} // namespace

LabTool::LabTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(14, 12, 14, 12);
    lay->setSpacing(10);

    // Les questions.
    const struct {
        const char* icon;
        QString title, intro;
    } questions[] = {
        {"function", tr("Que calcule cette fonction ?"),
         tr("Le Labo appelle la fonction avec des centaines de valeurs et cherche la formule la plus courte qui donne les mêmes résultats. "
            "Peu importe la façon dont le code est déguisé : seuls les résultats comptent.")},
        {"trace", tr("Où agit chaque octet ?"),
         tr("Chaque octet de l'entrée est changé à son tour, et l'exécution comparée pas à pas à celle d'origine : "
            "on voit l'instruction qui le lit, la première qu'il influence et le saut qu'il fait basculer.")},
        {"runToCursor", tr("Quelle entrée va le plus loin ?"),
         tr("Pour une fonction qui vérifie un texte caractère par caractère : le Labo essaie tous les caractères à chaque position et garde celui "
            "qui change le chemin suivi. Si la comparaison se fait d'un bloc, il montre à quoi l'entrée est comparée.")},
        {"analyze", tr("Quelle fonction transforme ceci en cela ?"),
         tr("Donnez une entrée et le résultat attendu : le Labo essaie toutes les fonctions du module, avec plusieurs ordres d'arguments.")},
        {"runToCursor", tr("Et si… ?"),
         tr("Le Labo continue depuis l'arrêt avec une autre valeur dans un registre ou en mémoire, et compare avec la suite normale : saut qui bascule, "
            "mémoire modifiée, textes apparus. Sans changement, il montre simplement ce qui va se passer, sans faire avancer le programme.")},
        {"search", tr("À quoi l'entrée est-elle comparée ?"),
         tr("Le Labo relève les comparaisons qui dépendent de l'entrée, caractère par caractère, par blocs ou par strcmp et memcmp, et montre la valeur attendue. "
            "Il la met à la place des octets comparés, puis recommence pour atteindre la comparaison suivante.")},
        {"key", tr("Quel est le mot de passe ?"),
         tr("Tout seul : le Labo repère les messages de réussite et d'échec, simule le code qui les affiche avec une entrée inconnue (saisie au clavier, "
            "argument du programme ou de la fonction), et demande au solveur celle qui mène à la réussite. Il lance ensuite le vrai programme avec la "
            "réponse et ne la donne que si la réussite s'affiche. Programmes en console.")},
        {"function", tr("Que donne cet appel ?"),
         tr("Choisissez les arguments et appelez la fonction dans un double. Vous verrez le résultat et les changements en mémoire. "
            "Modifiez une valeur pour refaire l'essai.")},
    };
    questions_ = new QButtonGroup(this);
    questions_->setExclusive(true);
    auto* grid = new QGridLayout;
    grid->setSpacing(6);
    for (int i = 0; i < int(std::size(questions)); ++i) {
        auto* b = new QToolButton;
        b->setObjectName(QStringLiteral("LabQuestion%1").arg(i));
        b->setCheckable(true);
        b->setIcon(theme::icon(QString::fromLatin1(questions[i].icon)));
        b->setText(questions[i].title);
        b->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        b->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        b->setMinimumHeight(34);
        b->setProperty("choice", true);
        b->setProperty("intro", questions[i].intro);
        questions_->addButton(b, i);
        if (i == Crack || i == Call) grid->addWidget(b, 0, i == Call ? 1 : 0);
        else grid->addWidget(b, i / 2 + 1, i % 2);
    }
    lay->addLayout(grid);
    intro_ = note({});
    intro_->setTextFormat(Qt::PlainText);
    lay->addWidget(intro_);

    // Fonction étudiée.
    functionRow_ = new QWidget;
    auto* fl = new QHBoxLayout(functionRow_);
    fl->setContentsMargins(0, 0, 0, 0);
    fl->addWidget(new QLabel(tr("Fonction :")));
    function_ = new QLineEdit;
    function_->setObjectName("LabFunction");
    function_->setPlaceholderText(tr("Nom ou adresse"));
    function_->setAccessibleName(tr("Fonction à étudier"));
    fl->addWidget(function_, 1);
    auto* fromCpu = new QPushButton(theme::icon("cpu"), tr("Celle du CPU"));
    fromCpu->setToolTip(tr("La fonction de l'instruction sélectionnée dans le désassembleur"));
    fl->addWidget(fromCpu);
    lay->addWidget(functionRow_);

    auto kinds = [this](bool number, const QString& name) {
        auto* c = new QComboBox;
        c->addItem(tr("Texte"), KindText);
        c->addItem(tr("Octets (hexa)"), KindHex);
        if (number) c->addItem(tr("Nombre"), KindNumber);
        c->setAccessibleName(name);
        return c;
    };
    auto form = [] {
        auto* w = new QWidget;
        auto* f = new QFormLayout(w);
        f->setContentsMargins(0, 0, 0, 0);
        f->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
        return f;
    };
    forms_ = new QStackedWidget;
    forms_->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);

    { // Que calcule cette fonction ?
        auto* f = form();
        arguments_ = new QSpinBox;
        arguments_->setObjectName("LabArguments");
        arguments_->setRange(1, 3);
        arguments_->setValue(2);
        f->addRow(tr("Nombre d'arguments (entiers) :"), arguments_);
        forms_->addWidget(f->parentWidget());
    }
    { // Où agit chaque octet ?
        auto* f = form();
        influenceFrom_ = new QComboBox;
        influenceFrom_->setObjectName("LabInfluenceFrom");
        influenceFrom_->addItem(tr("Appeler la fonction avec cette entrée"));
        influenceFrom_->addItem(tr("Partir de l'arrêt actuel"));
        f->addRow(tr("Exécution :"), influenceFrom_);
        influenceInput_ = new QStackedWidget;
        auto* call = new QWidget;
        auto* cl = new QGridLayout(call);
        cl->setContentsMargins(0, 0, 0, 0);
        influenceKind_ = kinds(false, tr("Type de l'entrée"));
        influenceValue_ = new QLineEdit;
        influenceValue_->setObjectName("LabInput");
        influenceValue_->setAccessibleName(tr("Entrée"));
        influenceOrder_ = new QComboBox;
        influenceOrder_->setAccessibleName(tr("Arguments de la fonction"));
        influenceOrder_->addItem(tr("f(entrée, longueur)"));
        influenceOrder_->addItem(tr("f(entrée, longueur, sortie)"));
        influenceOrder_->addItem(tr("f(sortie, entrée, longueur)"));
        influenceOrder_->addItem(tr("f(const QString&), Qt 6"));
        influenceOrder_->addItem(tr("f(const std::string&)"));
        influenceOrder_->setObjectName("LabOrder");
        influenceOrder_->setToolTip(tr("Une fonction qui prend moins d'arguments ignore les suivants."));
        cl->addWidget(influenceKind_, 0, 0);
        cl->addWidget(influenceValue_, 0, 1);
        cl->addWidget(influenceOrder_, 1, 0, 1, 2);
        cl->setColumnStretch(1, 1);
        auto* here = new QWidget;
        auto* hl = new QHBoxLayout(here);
        hl->setContentsMargins(0, 0, 0, 0);
        influenceAddress_ = new QLineEdit;
        influenceAddress_->setObjectName("LabAddress");
        influenceAddress_->setPlaceholderText(tr("Adresse des octets (ex. : rdi, 0x7FFC…)"));
        influenceAddress_->setAccessibleName(tr("Adresse des octets étudiés"));
        influenceSize_ = new QSpinBox;
        influenceSize_->setRange(1, 1024);
        influenceSize_->setValue(16);
        influenceSize_->setSuffix(tr(" octets"));
        influenceSize_->setAccessibleName(tr("Nombre d'octets étudiés"));
        hl->addWidget(influenceAddress_, 1);
        hl->addWidget(influenceSize_);
        influenceInput_->addWidget(call);
        influenceInput_->addWidget(here);
        f->addRow(tr("Entrée :"), influenceInput_);
        connect(influenceFrom_, &QComboBox::currentIndexChanged, this, [this](int i) {
            influenceInput_->setCurrentIndex(i);
            refreshRows();
        });
        forms_->addWidget(f->parentWidget());
    }
    { // Quelle entrée va le plus loin ?
        auto* f = form();
        climbLength_ = new QSpinBox;
        climbLength_->setObjectName("LabLength");
        climbLength_->setRange(0, 256);
        climbLength_->setSpecialValueText(tr("À deviner"));
        f->addRow(tr("Longueur :"), climbLength_);
        climbAlphabet_ = new QComboBox;
        climbAlphabet_->addItem(tr("Caractères imprimables"));
        climbAlphabet_->addItem(tr("Lettres et chiffres"));
        climbAlphabet_->addItem(tr("Chiffres"));
        climbAlphabet_->addItem(tr("Tous les octets (plus long)"));
        f->addRow(tr("Caractères essayés :"), climbAlphabet_);
        f->addRow(note(tr("La fonction reçoit l'adresse du texte, et sa longueur en second argument.")));
        forms_->addWidget(f->parentWidget());
    }
    { // Quelle fonction transforme ceci en cela ?
        auto* f = form();
        findModule_ = new QComboBox;
        findModule_->setObjectName("LabModule");
        f->addRow(tr("Module :"), findModule_);
        for (int i = 0; i < 3; ++i) {
            ExampleRow row{kinds(true, tr("Type de l'entrée")), new QLineEdit, kinds(true, tr("Type du résultat")), new QLineEdit};
            row.in->setObjectName(QStringLiteral("LabIn%1").arg(i));
            row.out->setObjectName(QStringLiteral("LabOut%1").arg(i));
            row.outKind->setObjectName(QStringLiteral("LabOutKind%1").arg(i));
            row.in->setAccessibleName(tr("Entrée"));
            row.out->setAccessibleName(tr("Résultat attendu"));
            row.in->setPlaceholderText(i ? QString() : tr("ceci"));
            row.out->setPlaceholderText(i ? QString() : tr("cela"));
            row.outKind->setCurrentIndex(KindNumber);
            auto* w = new QWidget;
            auto* l = new QHBoxLayout(w);
            l->setContentsMargins(0, 0, 0, 0);
            l->addWidget(row.inKind);
            l->addWidget(row.in, 1);
            l->addWidget(new QLabel(QStringLiteral("→")));
            l->addWidget(row.outKind);
            l->addWidget(row.out, 1);
            f->addRow(i ? tr("Autre exemple :") : tr("Exemple :"), w);
            examples_.push_back(row);
            // Les exemples sont de même nature.
            if (i) {
                connect(examples_[0].inKind, &QComboBox::currentIndexChanged, row.inKind, &QComboBox::setCurrentIndex);
                connect(examples_[0].outKind, &QComboBox::currentIndexChanged, row.outKind, &QComboBox::setCurrentIndex);
            }
        }
        findExtra_ = new QLineEdit;
        findExtra_->setPlaceholderText(tr("Facultatif : clé, graine… (nombres séparés par des espaces)"));
        f->addRow(tr("Autres arguments :"), findExtra_);
        forms_->addWidget(f->parentWidget());
    }
    { // Et si… ?
        auto* f = form();
        for (int i = 0; i < 3; ++i) {
            ChangeRow row{new QComboBox, new QComboBox, new QLineEdit};
            row.place->setObjectName(QStringLiteral("LabPlace%1").arg(i));
            row.place->setEditable(true);
            row.place->setInsertPolicy(QComboBox::NoInsert);
            row.place->lineEdit()->setPlaceholderText(i ? QString() : tr("rdi, rsp+0x10, 0x7FFC…"));
            row.place->setAccessibleName(tr("Registre ou adresse à changer"));
            row.place->setToolTip(tr("Un registre (rax) change le registre lui-même ; une adresse, un nom de variable globale ou un registre avec un décalage (rsp+0x10) "
                                     "change la mémoire à cet endroit. Pour la mémoire que désigne un registre : rdi+0."));
            row.kind->addItem(tr("Entier 8 bits"), KindInt8);
            row.kind->addItem(tr("Entier 16 bits"), KindInt16);
            row.kind->addItem(tr("Entier 32 bits"), KindInt32);
            row.kind->addItem(tr("Entier 64 bits"), KindInt64);
            row.kind->addItem(tr("Texte"), KindText);
            row.kind->addItem(tr("Texte terminé par un zéro"), KindTextZero);
            row.kind->addItem(tr("Octets (hexa)"), KindHex);
            row.kind->setCurrentIndex(2);
            row.kind->setAccessibleName(tr("Type de la valeur"));
            row.value->setObjectName(QStringLiteral("LabChange%1").arg(i));
            row.value->setAccessibleName(tr("Nouvelle valeur"));
            row.value->setPlaceholderText(i ? QString() : tr("nouvelle valeur"));
            // Un registre n'a pas de type à choisir.
            connect(row.place, &QComboBox::currentTextChanged, this, [this, kind = row.kind](const QString& text) {
                kind->setEnabled(!ws_.isOpen() || !labquery::generalRegister(ws_, text.trimmed().toLower().toStdString()));
            });
            auto* w = new QWidget;
            auto* l = new QHBoxLayout(w);
            l->setContentsMargins(0, 0, 0, 0);
            l->addWidget(row.place, 1);
            l->addWidget(new QLabel(QStringLiteral("=")));
            l->addWidget(row.kind);
            l->addWidget(row.value, 1);
            f->addRow(i ? tr("Et aussi :") : tr("Changer (facultatif) :"), w);
            changes_.push_back(row);
        }
        forms_->addWidget(f->parentWidget());
    }
    { // Quel est le mot de passe ?
        auto* f = form();
        crackTime_ = new QSpinBox;
        crackTime_->setObjectName("LabCrackTime");
        crackTime_->setRange(5, 3600);
        crackTime_->setValue(120);
        crackTime_->setSuffix(tr(" s"));
        f->addRow(tr("Temps maximum :"), crackTime_);
        crackSize_ = new QSpinBox;
        crackSize_->setObjectName("LabCrackSize");
        crackSize_->setRange(1, 1024);
        crackSize_->setValue(32);
        crackSize_->setSuffix(tr(" caractères"));
        f->addRow(tr("Longueur au plus :"), crackSize_);
        f->addRow(note(tr("Le programme ne bouge pas : son code est simulé. Pour vérifier la réponse, une copie est lancée à part, hors du débogueur.")));
        forms_->addWidget(f->parentWidget());
    }
    forms_->addWidget(callForm());
    lay->addWidget(forms_);
    // Questions qui partent de l'arrêt actuel.
    stopRow_ = new QWidget;
    auto* sl = new QHBoxLayout(stopRow_);
    sl->setContentsMargins(0, 0, 0, 0);
    sl->addWidget(new QLabel(tr("S'arrêter à :")));
    stop_ = new QLineEdit;
    stop_->setObjectName("LabStop");
    stop_->setPlaceholderText(tr("Au retour de la fonction"));
    stop_->setAccessibleName(tr("Adresse où l'essai s'arrête"));
    stop_->setToolTip(tr("Nom ou adresse. Utile quand la fonction agit à l'extérieur (fenêtre, fichier) avant de se terminer : l'essai serait arrêté là. "
                         "Si le programme prend un autre chemin, l'essai finit au retour de la fonction."));
    stop_->setClearButtonEnabled(true);
    sl->addWidget(stop_, 1);
    auto* stopCpu = new QPushButton(theme::icon("cpu"), tr("Ligne du CPU"));
    stopCpu->setToolTip(tr("L'instruction sélectionnée dans le désassembleur"));
    sl->addWidget(stopCpu);
    lay->addWidget(stopRow_);
    connect(stopCpu, &QPushButton::clicked, this, [this] {
        if (ws_.codeCursor()) stop_->setText(ws_.addressExpression(ws_.codeCursor()));
    });
    stackOnly_ = new QCheckBox(tr("Passer tous les arguments par la pile"));
    stackOnly_->setObjectName("LabStackOnly");
    stackOnly_->setToolTip(tr("Programme 32 bits : par défaut, les registres que la fonction lit d'emblée (ecx, edx, eax) reçoivent les premiers arguments. "
                              "À cocher si cette déduction se trompe."));
    lay->addWidget(stackOnly_);

    auto* bar = new QHBoxLayout;
    run_ = new QPushButton(tr("Lancer l'expérience"));
    run_->setObjectName("Primary");
    bar->addWidget(run_);
    keepCall_ = new QPushButton(tr("Garder comme A"));
    keepCall_->setObjectName("LabKeepCall");
    bar->addWidget(keepCall_);
    connect(keepCall_, &QPushButton::clicked, this, [this] {
        if (reference_) {
            resetCalls();
        } else if (lastCall_) {
            reference_ = lastCall_;
            refreshCallControls();
        }
    });
    callGraph_ = new QPushButton(theme::icon("graph"), tr("Graphe"));
    callGraph_->setObjectName("LabCallGraph");
    bar->addWidget(callGraph_);
    connect(callGraph_, &QPushButton::clicked, this, [this] {
        if (const auto& paths = ws_.labPaths()) emit ws_.graphRequested(paths->function);
    });
    copyLua_ = new QPushButton(tr("Copier en Lua"));
    copyLua_->setObjectName("LabCopyLua");
    copyLua_->setToolTip(tr("Copier l'appel dans le presse-papiers pour le rejouer dans la console Lua."));
    bar->addWidget(copyLua_);
    connect(copyLua_, &QPushButton::clicked, this, [this] {
        if (const auto call = readCall()) {
            if (callInputError_) clearAnswer();
            QApplication::clipboard()->setText(call->lua);
            state_->setText(tr("Appel Lua copié."));
        } else {
            // readCall a déjà affiché le champ à corriger. Ne pas lui associer le résultat précédent.
            callInputError_ = true;
            clearTable();
            clearCallResult();
            state_->setText(tr("Copie impossible. Presse-papiers inchangé."));
        }
    });
    progress_ = new QProgressBar;
    progress_->setRange(0, 1000);
    progress_->setTextVisible(false);
    progress_->setFixedSize(160, 8);
    progress_->hide();
    bar->addWidget(progress_);
    state_ = new QLabel;
    state_->setObjectName("Dim");
    state_->setWordWrap(true);
    bar->addWidget(state_, 1);
    lay->addLayout(bar);

    verdict_ = new QLabel;
    verdict_->setWordWrap(true);
    verdict_->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    verdict_->setContentsMargins(0, 8, 0, 0);
    lay->addWidget(verdict_);
    detail_ = note({});
    detail_->setTextFormat(Qt::PlainText);
    detail_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    lay->addWidget(detail_);
    table_ = new QTableWidget;
    table_->setObjectName("LabResults");
    table_->setAccessibleName(tr("Résultats du Labo"));
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setAlternatingRowColors(true);
    table_->setShowGrid(false);
    table_->verticalHeader()->hide();
    table_->verticalHeader()->setDefaultSectionSize(22);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setFont(theme::monospaceFont());
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    lay->addWidget(table_, 1);
    lay->addStretch(0);

    connect(questions_, &QButtonGroup::idClicked, this, [this](int id) { ask(Question(id)); });
    connect(fromCpu, &QPushButton::clicked, this, [this] {
        if (ws_.codeCursor()) setFunction(ws_.codeCursor());
    });
    connect(run_, &QPushButton::clicked, this, [this] { running_ ? void(cancel_ = true) : start(); });
    connect(function_, &QLineEdit::textChanged, this, [this] {
        if (reference_ || lastCall_) resetCalls();
        suggestedAddress_ = 0;
        prototype_->hide();
    });
    connect(function_, &QLineEdit::editingFinished, this, &LabTool::suggestCall);
    connect(function_, &QLineEdit::returnPressed, this, &LabTool::suggestCall);
    connect(&ws_, &Workspace::labelsChanged, this, [this] {
        if (suggestedAddress_ && ws_.typeAt(suggestedAddress_) == suggestedType_ && ws_.programTypes() == suggestedDeclarations_) return;
        suggestedAddress_ = 0;
        suggestCall();
    });
    connect(&ws_, &Workspace::stopStateChanged, this, [this](bool newStop) {
        if (newStop) resetCalls();
    });
    for (QLineEdit* e : findChildren<QLineEdit*>())
        if (!qobject_cast<QSpinBox*>(e->parentWidget())) connect(e, &QLineEdit::returnPressed, this, [this] { if (!running_ && run_->isEnabled()) start(); });
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int row, int column) {
        const auto* item = table_->item(row, column);
        const uint64_t a = item ? item->data(AddressRole).toULongLong() : 0;
        if (!a) return;
        if (item->data(DataRole).toBool()) emit ws_.dataRequested(a);
        else emit ws_.codeRequested(a);
    });
    connect(table_, &QWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        QTableWidgetItem* item = table_->itemAt(pos);
        if (!item) return;
        const uint64_t a = item->data(AddressRole).toULongLong();
        QMenu m(this);
        if (a && item->data(DataRole).toBool()) {
            m.addAction(theme::icon("hex"), tr("Afficher en mémoire"), this, [this, a] { emit ws_.dataRequested(a); });
        } else if (a) {
            m.addAction(theme::icon("cpu"), tr("Afficher dans le CPU"), this, [this, a] { emit ws_.codeRequested(a); });
            m.addAction(theme::icon("lab"), tr("Étudier cette fonction"), this, [this, a] {
                setFunction(a);
                ask(Formula);
            });
        }
        m.addAction(tr("Copier"), this, [text = item->text()] { QApplication::clipboard()->setText(text); });
        m.exec(table_->viewport()->mapToGlobal(pos));
    });
    connect(&watcher_, &QFutureWatcherBase::finished, this, &LabTool::finished);
    poll_.setInterval(100);
    connect(&poll_, &QTimer::timeout, this, [this] {
        if (question_ == Crack) {
            const qint64 ms = clock_.elapsed();
            progress_->setValue(int(std::min<qint64>(1000, ms / std::max(1, crackTime_->value()))));
            state_->setText(tr("Recherche… %L1 s").arg(ms / 1000));
            return;
        }
        progress_->setValue(permille_);
        state_->setText(tr("%L1 expériences…").arg(qulonglong(runs_.load())));
    });
    connect(&ws, &Workspace::debugStateChanged, this, &LabTool::refreshState);
    // Après le CPU, qui choisit sa ligne au même signal.
    connect(&ws, &Workspace::debugStateChanged, this, &LabTool::proposeFunction, Qt::QueuedConnection);
    connect(&ws, &Workspace::analysisFinished, this, &LabTool::proposeFunction, Qt::QueuedConnection);
    connect(&ws, &Workspace::processChanged, this, [this] {
        if (running_) {
            cancel_ = true;
            discardResult_ = true;
        }
        clearAnswer();
        resetCalls();
        suggestedAddress_ = 0;
        prototype_->hide();
        if (function_->text() == proposed_) function_->clear();
        proposed_.clear();
        // Adresses de l'ancien programme.
        stop_->clear();
        influenceAddress_->clear();
        for (const ChangeRow& row : changes_) {
            row.place->clear();
            row.value->clear();
            if (!ws_.isOpen()) continue;
            for (int f = 0; f < (ws_.process().is64Bit() ? 16 : 8); ++f) row.place->addItem(labquery::registerName(ws_, f));
            row.place->setCurrentIndex(-1);
            row.place->clearEditText();
        }
        refreshModules();
        refreshState();
    });
    connect(&ws, &Workspace::analysisFinished, this, &LabTool::refreshModules);
    connect(&ws, &Workspace::aboutToCloseProcess, this, &LabTool::stop);
    connect(&ws, &Workspace::labRequested, this, [this](uint64_t a) {
        if (reference_ && a == reference_->function) {
            ask(Call);
            return;
        }
        setFunction(a);
        if (functionRow_->isHidden()) ask(Call);
    });
    connect(&ws, &Workspace::labBytesRequested, this, &LabTool::studyBytes);
    connect(&ws, &Workspace::labChangeRequested, this, &LabTool::proposeChange);
    connect(&ws, &Workspace::labStopRequested, this, [this](uint64_t a) {
        if (running_) return;
        stop_->setText(ws_.addressExpression(a));
        if (!fromStop()) ask(WhatIf);
    });
    ask(Formula);
    refreshModules();
    refreshState();
}

LabTool::~LabTool() { stop(); }

QWidget* LabTool::callForm()
{
    auto* form = new QWidget;
    auto* layout = new QVBoxLayout(form);
    layout->setContentsMargins(0, 0, 0, 0);
    prototype_ = new QLabel;
    prototype_->setObjectName("LabCallPrototype");
    prototype_->setFont(theme::monospaceFont());
    prototype_->setTextFormat(Qt::PlainText);
    prototype_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    prototype_->setWordWrap(true);
    prototype_->hide();
    layout->addWidget(prototype_);
    auto* header = new QHBoxLayout;
    header->addWidget(new QLabel(tr("Arguments :")));
    callCount_ = new QComboBox;
    callCount_->setObjectName("LabCallCount");
    callCount_->setAccessibleName(tr("Nombre d'arguments"));
    for (int i = 0; i <= 12; ++i) callCount_->addItem(QString::number(i));
    header->addWidget(callCount_);
    header->addStretch();
    header->addWidget(new QLabel(tr("Retour :")));
    callReturn_ = new QComboBox;
    callReturn_->setObjectName("LabCallReturn");
    callReturn_->setAccessibleName(tr("Type du résultat"));
    callReturn_->addItem(tr("Automatique"), AutoReturn);
    callReturn_->addItem(tr("Entier signé 32 bits"), IntReturn);
    callReturn_->addItem(tr("Aucun (void)"), VoidReturn);
    header->addWidget(callReturn_);
    layout->addLayout(header);

    // Trois lignes visibles, même pour les appels longs, pour laisser la place aux résultats.
    auto* scroll = new QScrollArea;
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidgetResizable(true);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    auto* rows = new QWidget;
    auto* list = new QVBoxLayout(rows);
    list->setContentsMargins(0, 0, 0, 0);
    list->setSpacing(4);
    for (int i = 0; i < callCount_->count() - 1; ++i) {
        auto* line = new QWidget;
        auto* row = new QHBoxLayout(line);
        row->setContentsMargins(0, 0, 0, 0);
        auto* number = new QLabel(QString::number(i + 1));
        number->setMinimumWidth(number->fontMetrics().horizontalAdvance("12"));
        row->addWidget(number);
        CallRow arg{new QComboBox, new QLineEdit, new QSpinBox, number};
        arg.kind->setObjectName(QStringLiteral("LabCallKind%1").arg(i));
        arg.kind->setAccessibleName(tr("Type de l'argument %1").arg(i + 1));
        arg.kind->addItem(tr("Entier"), KindNumber);
        arg.kind->addItem(tr("Adresse"), KindAddress);
        arg.kind->addItem(tr("Texte (UTF-8)"), KindText);
        arg.kind->addItem(tr("Octets (hexa)"), KindHex);
        arg.kind->addItem(tr("Tampon de sortie"), KindOutput);
        arg.value->setObjectName(QStringLiteral("LabCallValue%1").arg(i));
        arg.value->setAccessibleName(tr("Argument %1").arg(i + 1));
        arg.size->setObjectName(QStringLiteral("LabCallSize%1").arg(i));
        arg.size->setAccessibleName(tr("Nombre d'octets à relire"));
        arg.size->setRange(1, int(Lab::kBuffer));
        arg.size->setValue(256);
        arg.size->setSuffix(tr(" octets"));
        arg.size->setToolTip(tr("Nombre d'octets à relire après l'appel. Si la fonction attend une longueur, ajoutez-la comme argument entier."));
        row->addWidget(arg.kind);
        row->addWidget(arg.value, 1);
        row->addWidget(arg.size, 1);
        auto showKind = [arg] {
            const int kind = arg.kind->currentData().toInt();
            arg.size->setVisible(kind == KindOutput);
            arg.value->setVisible(kind != KindOutput);
            arg.value->setPlaceholderText(kind == KindAddress ? tr("Symbole, registre ou adresse")
                                          : kind == KindHex   ? QStringLiteral("41 00 FF")
                                          : kind == KindText  ? tr("Texte sans guillemets")
                                                              : QStringLiteral("42, -1, 0x2A…"));
        };
        connect(arg.kind, &QComboBox::currentIndexChanged, this, showKind);
        showKind();
        callRows_.push_back(arg);
        list->addWidget(line);
    }
    scroll->setWidget(rows);
    layout->addWidget(scroll);
    connect(callCount_, &QComboBox::currentIndexChanged, this, [this, list, scroll](int count) {
        for (int i = 0; i < list->count(); ++i) list->itemAt(i)->widget()->setVisible(i < count);
        const int shown = std::min(count, 3);
        scroll->setVisible(shown > 0);
        const auto& first = callRows_.front();
        const int height = std::max({first.kind->sizeHint().height(), first.value->sizeHint().height(), first.size->sizeHint().height()});
        if (shown) scroll->setFixedHeight(shown * height + (shown - 1) * list->spacing());
    });
    callCount_->setCurrentIndex(2);
    return form;
}

void LabTool::suggestCall()
{
    if (question_ != Call || running_ || !ws_.isOpen() || !ws_.symbols()) return;
    const auto at = labquery::resolve(ws_, function_->text());
    if (at && *at == suggestedAddress_) return; // conserver les corrections manuelles
    suggestedAddress_ = at.value_or(0);
    prototype_->clear();
    prototype_->hide();
    for (size_t i = 0; i < callRows_.size(); ++i) {
        callRows_[i].label->setText(QString::number(i + 1));
        callRows_[i].label->setToolTip({});
    }
    if (!at) return;
    suggestedType_ = ws_.typeAt(*at);
    suggestedDeclarations_ = ws_.programTypes();
    const auto item = DecompilerFacts(ws_).callSignature(*at);
    const QString name = item.value("name").toString(function_->text());
    auto proto = item.value("proto").toObject();
    // Employer le même analyseur de déclarations C que le décompilateur.
    if (proto.contains("c") || (!name.isEmpty() && suggestedDeclarations_.contains(name))) {
        const auto own = QuickDecompiler(ws_).check(*at, {{"callPrototype", name}, {"prototype", proto.value("c")}});
        if (own.contains("proto")) proto = own.value("proto").toObject();
    }
    if (!proto.contains("args")) return;
    const auto args = proto.value("args").toArray();
    const QString ret = proto.value("ret").toString().trimmed();
    QStringList declarations, names;
    std::vector<int> kinds;
    bool output = false;
    bool supported = args.size() <= qsizetype(callRows_.size()) && ret != "float" && ret != "double" && ret != "long double";
    const int word = ws_.process().is64Bit() ? 8 : 4;
    static const QRegularExpression qualifiers(QStringLiteral("\\b(const|volatile|restrict)\\b|\\s+"));
    static const QRegularExpression destination(QStringLiteral("^(dest|dst|out|output|result)$"), QRegularExpression::CaseInsensitiveOption);
    for (const auto& arg : args) {
        const QJsonObject p = arg.toObject();
        const QString type = p.value("type").toString().trimmed(), label = p.value("name").toString();
        declarations << (type + QLatin1Char(' ') + label).trimmed();
        names << label;
        const QString t = QString(type).remove(qualifiers);
        const bool pointer = t.endsWith('*') || t.endsWith('&') || t.contains('[');
        if (!pointer && (p.value("size").toInt() > word || t == "float" || t == "double" || t == "longdouble" ||
                         type.startsWith("struct ") || type.startsWith("union "))) supported = false;
        int kind = pointer ? KindAddress : KindNumber;
        if (pointer && !output && destination.match(label).hasMatch() && !t.endsWith("**") && !type.contains("const")) {
            output = true;
            kind = KindOutput;
        } else if (t == "char*" || t == "char[]") kind = KindText;
        else if (t == "uint8_t*" || t == "unsignedchar*" || t == "int8_t*") kind = KindHex;
        kinds.push_back(kind);
    }
    if (proto.value("va").toBool()) declarations << QStringLiteral("...");
    const QString signature = (ret + QLatin1Char(' ') + name).trimmed() + QLatin1Char('(') + declarations.join(", ") + QLatin1Char(')');
    prototype_->setToolTip(signature);
    prototype_->setText(prototype_->fontMetrics().elidedText(signature, Qt::ElideRight, std::max(340, width() - 34)) +
                        (supported ? QString() : QLatin1Char('\n') + tr("Ce prototype ne peut pas être rempli automatiquement.")));
    prototype_->show();
    if (!supported) return;
    callCount_->setCurrentIndex(int(args.size()));
    callReturn_->setCurrentIndex(ret == "void" ? VoidReturn : ret == "int" || ret == "int32_t" ? IntReturn : AutoReturn);
    for (size_t i = 0; i < kinds.size(); ++i) {
        const auto& row = callRows_[i];
        row.kind->setCurrentIndex(row.kind->findData(kinds[i]));
        row.label->setToolTip(declarations[i]);
        if (!names[i].isEmpty()) row.label->setText(row.label->fontMetrics().elidedText(names[i], Qt::ElideRight, 90));
    }
}

void LabTool::resetCalls()
{
    if (question_ == Call && (reference_ || lastCall_)) clearAnswer();
    reference_.reset();
    clearCallResult();
}

void LabTool::clearCallResult()
{
    lastCall_.reset();
    ws_.setLabPaths({});
    refreshCallControls();
}

void LabTool::refreshCallControls()
{
    keepCall_->setVisible(question_ == Call);
    keepCall_->setEnabled(!running_ && (reference_ || lastCall_));
    keepCall_->setText(reference_ ? tr("Retirer A") : tr("Garder comme A"));
    keepCall_->setToolTip(reference_ ? tr("Revenir à un appel simple.") : tr("Conserver les arguments du dernier appel pour les comparer à un autre essai."));
    callGraph_->setVisible(question_ == Call && reference_ && ws_.labPaths());
    if (question_ != Call) return;
    if (!running_) run_->setText(idleLabel());
    const QString title = reference_ ? tr("A = %1").arg(reference_->display) : questions_->button(Call)->property("intro").toString();
    intro_->setText(reference_ ? intro_->fontMetrics().elidedText(title, Qt::ElideMiddle, std::max(320, width() - 36)) : title);
    intro_->setToolTip(reference_ ? title : QString());
}

void LabTool::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    QTimer::singleShot(0, this, &LabTool::proposeFunction);
}

void LabTool::proposeFunction()
{
    if (running_ || reference_ || !isVisible() || !ws_.stopped() || !ws_.codeCursor()) return;
    if (!function_->text().isEmpty() && function_->text() != proposed_) return; // choisie par l'utilisateur
    setFunction(ws_.codeCursor());
    proposed_ = function_->text();
}

void LabTool::stop()
{
    cancel_ = true;
    watcher_.waitForFinished();
}

void LabTool::ask(Question question)
{
    if (running_) { // la question en cours garde la main
        if (auto* b = questions_->button(question_)) b->setChecked(true);
        return;
    }
    questions_->button(question)->setChecked(true);
    intro_->setText(questions_->button(question)->property("intro").toString());
    if (question_ != question) clearAnswer();
    question_ = question;
    run_->setText(idleLabel());
    forms_->setCurrentIndex(formOf(question));
    // La pile prend la hauteur du formulaire montré, pas du plus grand.
    for (int i = 0; i < forms_->count(); ++i)
        forms_->widget(i)->setSizePolicy(QSizePolicy::Preferred, i == formOf(question) ? QSizePolicy::Preferred : QSizePolicy::Ignored);
    forms_->adjustSize();
    refreshRows();
    if (question == Call) suggestCall();
}

bool LabTool::fromStop() const
{
    return question_ == WhatIf || (formOf(question_) == Influence && influenceFrom_->currentIndex() == 1);
}

void LabTool::refreshRows()
{
    functionRow_->setVisible(question_ != Find && question_ != Crack && !fromStop());
    copyLua_->setVisible(question_ == Call);
    refreshCallControls();
    stopRow_->setVisible(fromStop());
    refreshStackOnly();
}

void LabTool::studyBytes(uint64_t address, int size)
{
    if (running_) return;
    influenceFrom_->setCurrentIndex(1);
    influenceAddress_->setText(hexa(address));
    influenceSize_->setValue(size);
    ask(question_ == Compare ? Compare : Influence);
}

void LabTool::proposeChange(const QString& place, int size, uint64_t value)
{
    if (running_) return;
    ask(WhatIf);
    // La ligne qui porte déjà sur cet endroit, sinon la première libre, sinon la dernière.
    auto row = std::find_if(changes_.begin(), changes_.end(), [&](const ChangeRow& r) { return r.place->currentText().trimmed().compare(place, Qt::CaseInsensitive) == 0; });
    if (row == changes_.end()) row = std::find_if(changes_.begin(), changes_.end(), [](const ChangeRow& r) { return r.place->currentText().trimmed().isEmpty(); });
    if (row == changes_.end()) --row;
    row->place->setEditText(place);
    if (size) row->kind->setCurrentIndex(row->kind->findData(size == 1 ? KindInt8 : size == 2 ? KindInt16 : size == 4 ? KindInt32 : KindInt64));
    row->value->setText(hexa(value));
    row->value->setFocus();
    row->value->selectAll();
}

std::optional<LabTool::Stop> LabTool::stopAddress()
{
    Stop s;
    const uint64_t back = labquery::returnAddress(ws_).value_or(0);
    const QString text = stop_->text().trimmed();
    if (text.isEmpty()) {
        if (!back) {
            answer(tr("Retour de la fonction introuvable"), tr("La pile d'appels ne donne pas l'adresse où la fonction revient. Choisissez où l'essai s'arrête."), false);
            stop_->setFocus();
            return std::nullopt;
        }
        s.until = back;
        return s;
    }
    const auto a = labquery::resolve(ws_, text);
    uint8_t probe = 0;
    if (!a || ws_.process().read(*a, &probe, 1) != 1) {
        answer(tr("Adresse d'arrêt introuvable"), tr("« %1 » n'est ni un nom connu ni une adresse lisible.").arg(text), false);
        return std::nullopt;
    }
    const auto regs = ws_.debugger()->registers(ws_.debugger()->currentThread());
    if (regs && regs->rip == *a) {
        answer(tr("Le programme est déjà à cette adresse"), tr("Choisissez une instruction plus loin, ou videz le champ pour aller au retour de la fonction."), false);
        return std::nullopt;
    }
    s.until = *a;
    s.chosen = *a != back;
    if (s.chosen) s.orUntil = back;
    return s;
}

void LabTool::setFunction(uint64_t address)
{
    if (!ws_.isOpen() || running_) return;
    uint64_t start = address;
    if (auto an = ws_.analysis(address)) {
        if (const AnalyzedFunction* f = an->functionAt(address)) start = f->start;
    } else if (auto* sym = ws_.symbols()) {
        if (auto hit = sym->lookup(address)) start = hit->start;
    }
    // Le nom s'il redonne bien cette adresse, sinon module+décalage.
    QString text = ws_.addressExpression(start);
    if (auto* sym = ws_.symbols())
        if (auto hit = sym->lookup(start); hit && hit->start == start && sym->addressOf(hit->shortName) == start) text = QString::fromStdString(hit->shortName);
    proposed_.clear();
    function_->setText(text);
    suggestCall();
}

std::optional<uint64_t> LabTool::functionAddress()
{
    const QString text = function_->text().trimmed();
    if (text.isEmpty()) {
        answer(tr("Quelle fonction ?"), tr("Tapez son nom ou son adresse, ou faites un clic droit sur elle dans le CPU ou la liste des fonctions."), false);
        function_->setFocus();
        return std::nullopt;
    }
    const auto a = labquery::resolve(ws_, text);
    if (!a) {
        answer(tr("Fonction introuvable"), tr("« %1 » n'est ni un nom connu ni une adresse.").arg(text), false);
        return std::nullopt;
    }
    return a;
}

std::optional<LabTool::Target> LabTool::target()
{
    const auto a = functionAddress();
    return a ? std::optional(labquery::target(ws_, *a)) : std::nullopt;
}

std::optional<LabValue> LabTool::value(const QComboBox* kind, const QLineEdit* field)
{
    LabValue v;
    const QString text = field->text();
    switch (kind->currentData().toInt()) {
    case KindText: {
        const QByteArray b = text.toUtf8();
        v.bytes.assign(b.begin(), b.end());
        break;
    }
    case KindHex: {
        QString clean = text;
        clean.remove(QRegularExpression(QStringLiteral("0x|[\\s,;:-]"), QRegularExpression::CaseInsensitiveOption));
        static const QRegularExpression digits(QStringLiteral("^([0-9A-Fa-f]{2})*$"));
        if (!digits.match(clean).hasMatch()) {
            answer(tr("Octets illisibles"), tr("« %1 » : des paires de chiffres hexadécimaux sont attendues (ex. : 48 65 6C).").arg(text), false);
            return std::nullopt;
        }
        const QByteArray b = QByteArray::fromHex(clean.toLatin1());
        v.bytes.assign(b.begin(), b.end());
        break;
    }
    default: {
        bool ok = false;
        v.number = true;
        const QString t = text.trimmed();
        v.value = t.startsWith(QLatin1Char('-')) ? static_cast<uint64_t>(t.toLongLong(&ok, 0)) : t.toULongLong(&ok, 0);
        if (!ok) {
            answer(tr("Nombre illisible"), tr("« %1 » : un nombre décimal, ou hexadécimal précédé de 0x, est attendu.").arg(text), false);
            return std::nullopt;
        }
    }
    }
    if (!v.number && (v.bytes.empty() || v.bytes.size() > Lab::kBuffer)) {
        answer(tr("Entrée vide"), tr("Il faut au moins un octet."), false);
        return std::nullopt;
    }
    return v;
}

// ---------------------------------------------------------------- lancement

void LabTool::start()
{
    if (running_) return;
    clearAnswer();
    Job job;
    switch (question_) {
    case Formula: job = formulaJob(); break;
    case Influence: job = influenceJob(); break;
    case Climb: job = climbJob(); break;
    case WhatIf: job = whatIfJob(); break;
    case Compare: job = compareJob(); break;
    case Call: job = callJob(); break;
    case Crack: return launchCrack();
    default: job = findJob(); break;
    }
    if (job) launch(std::move(job));
}

void LabTool::launch(Job job)
{
    DebugSession* dbg = ws_.debugger();
    if (!dbg || !ws_.stopped()) {
        refreshState();
        return;
    }
    running_ = true;
    cancel_ = false;
    permille_ = 0;
    runs_ = 0;
    clock_.start();
    progress_->setValue(0);
    progress_->show();
    run_->setText(tr("Arrêter"));
    copyLua_->setEnabled(false);
    keepCall_->setEnabled(false);
    if (question_ == Call) {
        functionRow_->setEnabled(false);
        forms_->currentWidget()->setEnabled(false);
        stackOnly_->setEnabled(false);
    }
    poll_.start();
    watcher_.setFuture(QtConcurrent::run([this, dbg, job = std::move(job), stackOnly = !stackOnly_->isHidden() && stackOnly_->isChecked()]() -> Result {
        std::string error;
        auto lab = Lab::create(*dbg, &error);
        if (!lab) return {{}, QString::fromStdString(error)};
        lab->setStackOnly(stackOnly);
        Result r;
        r.show = job(*lab, [this, &lab](double p) {
            permille_ = static_cast<int>(p * 1000);
            runs_ = lab->runs();
            return !cancel_;
        });
        runs_ = lab->runs();
        return r;
    }));
}

void LabTool::launchCrack()
{
    if (!ws_.isOpen() || !ws_.stopped()) {
        refreshState();
        return;
    }
    const auto module = ws_.process().mainModule();
    auto analysis = module ? ws_.analysis(module->base) : nullptr;
    if (!analysis) {
        answer(tr("Programme pas encore analysé"), tr("Attendez la fin de l'analyse du module (Analyse › Analyser le module du CPU)."), false);
        return;
    }
    running_ = true;
    cancel_ = false;
    permille_ = 0;
    runs_ = 0;
    clock_.start();
    progress_->setValue(0);
    progress_->show();
    run_->setText(tr("Arrêter"));
    poll_.start();
    setColumns({tr("Étapes")});
    CrackOptions o;
    o.ms = crackTime_->value() * 1000;
    o.size = crackSize_->value();
    o.thread = ws_.threadBase();
    // Le récit s'affiche au fil de la recherche.
    QPointer<LabTool> self(this);
    CrackStep step = [self](const QString& line) {
        QMetaObject::invokeMethod(qApp, [self, line] {
            if (self && self->running_) self->addRow({line}, {});
        }, Qt::QueuedConnection);
    };
    const cm::Process* process = &ws_.process();
    cm::SymbolTable* symbols = ws_.symbols();
    watcher_.setFuture(QtConcurrent::run([this, process, symbols, analysis, o, step]() -> Result {
        const CrackResult r = crackProgram(*process, symbols, analysis, o, &cancel_, step);
        Result out;
        out.show = [this, r] {
            if (r.found && r.from == QLatin1String("window")) {
                answer(tr("Mot de passe : « %1 »").arg(QString::fromLocal8Bit(r.input)),
                       tr("À taper dans le champ de la fenêtre. Vérifié en simulation : avec cette réponse, le code du programme affiche la réussite."),
                       true);
                addRow({tr("Réponse : « %1 »").arg(QString::fromLocal8Bit(r.input))}, {r.function}, theme::Good);
            } else if (r.found) {
                answer(tr("Mot de passe : « %1 »").arg(QString::fromLocal8Bit(r.input)),
                       (r.from == QLatin1String("argv") ? tr("À donner en premier argument du programme. ") : tr("À taper au clavier. ")) +
                           tr("Vérifié : avec cette réponse, le programme affiche :\n%1").arg(r.output.trimmed()),
                       true);
                addRow({tr("Réponse : « %1 »").arg(QString::fromLocal8Bit(r.input))}, {r.function}, theme::Good);
            } else {
                answer(tr("Mot de passe non trouvé"), tr("Aucune réponse n'a été vérifiée dans le vrai programme. Les étapes ci-dessous disent ce qui a été essayé."), false);
            }
        };
        return out;
    }));
}

QString LabTool::idleLabel() const
{
    if (question_ == Call) return reference_ ? tr("Comparer A et B") : tr("Appeler la fonction");
    return question_ == Crack ? tr("Trouver le mot de passe") : tr("Lancer l'expérience");
}

void LabTool::finished()
{
    running_ = false;
    functionRow_->setEnabled(true);
    forms_->currentWidget()->setEnabled(true);
    stackOnly_->setEnabled(true);
    poll_.stop();
    progress_->hide();
    run_->setText(idleLabel());
    if (discardResult_) {
        // Des messages de progression pouvaient encore être dans la file de l'interface.
        discardResult_ = false;
        clearAnswer();
        refreshState();
        return;
    }
    const Result r = watcher_.result();
    const qint64 ms = clock_.elapsed();
    if (!r.error.isEmpty()) answer(tr("Le Labo n'a pas pu démarrer"), r.error, false);
    else if (cancel_) answer(tr("Expérience arrêtée"), {}, false);
    else if (r.show) {
        r.show();
        ws_.log(tr("Labo : %1").arg(verdict_->text()));
    }
    refreshState();
    if (r.show && !cancel_ && run_->isEnabled() && question_ == Crack)
        state_->setText(tr("Recherche en %L1 s. Le programme n'a pas bougé.").arg(double(ms) / 1000, 0, 'f', 1));
    else if (r.show && !cancel_ && run_->isEnabled())
        state_->setText((runs_ == 1 ? tr("%L1 expérience en %L2 s. Le programme n'a pas bougé.") : tr("%L1 expériences en %L2 s. Le programme n'a pas bougé."))
                            .arg(qulonglong(runs_.load())).arg(double(ms) / 1000, 0, 'f', 1));
}

// Réglage propre aux programmes 32 bits, sans objet quand aucune fonction n'est appelée (départ de l'arrêt actuel).
void LabTool::refreshStackOnly()
{
    stackOnly_->setVisible(!fromStop() && question_ != Crack && ws_.isOpen() && !ws_.process().is64Bit());
}

void LabTool::refreshState()
{
    refreshStackOnly();
    if (running_) return;
    const bool ready = ws_.stopped();
    if (!ready) resetCalls();
    run_->setEnabled(ready);
    copyLua_->setEnabled(ready);
    refreshCallControls();
    showIdleState();
}

void LabTool::showIdleState()
{
    state_->setText(ws_.stopped()      ? tr("Programme arrêté : prêt.")
                    : ws_.attached()   ? tr("Mettez le programme en pause : les expériences partent de son état arrêté.")
                    : ws_.isOpen()     ? tr("Attachez le débogueur et mettez le programme en pause.")
                                       : tr("Ouvrez un programme : les expériences partent de son état arrêté."));
}

void LabTool::refreshModules()
{
    const QVariant keep = findModule_->currentData();
    findModule_->clear();
    for (const auto& a : ws_.analyses())
        findModule_->addItem(tr("%1 (%L2 fonctions)").arg(QString::fromStdString(a->module.name)).arg(qulonglong(a->functions.size())),
                             QVariant::fromValue<qulonglong>(a->module.base));
    findModule_->setCurrentIndex(std::max(0, findModule_->findData(keep)));
}

// ---------------------------------------------------------------- réponses

void LabTool::clearAnswer()
{
    callInputError_ = false;
    if (!running_) showIdleState();
    verdict_->clear();
    detail_->clear();
    detail_->hide();
    clearTable();
}

void LabTool::clearTable()
{
    table_->clear();
    table_->setRowCount(0);
    table_->setColumnCount(0);
    table_->hide();
}

void LabTool::answer(const QString& verdict, const QString& detail, bool good)
{
    // Par feuille de style : celle du thème passerait avant setFont() et la palette.
    verdict_->setStyleSheet(QStringLiteral("font-size: %1px; font-weight: 600; color: %2;")
                                .arg(qRound(QFontMetricsF(QApplication::font()).height() * 1.3))
                                .arg((good ? theme::Good : theme::surfaces().Text).name()));
    verdict_->setTextFormat(Qt::PlainText);
    verdict_->setText(verdict);
    detail_->setText(detail);
    detail_->setVisible(!detail.isEmpty());
}

void LabTool::setColumns(const QStringList& headers)
{
    table_->setColumnCount(int(headers.size()));
    table_->setHorizontalHeaderLabels(headers);
    table_->show();
}

void LabTool::addRow(const QStringList& cells, const std::vector<uint64_t>& addresses, const QColor& color)
{
    const int row = table_->rowCount();
    table_->insertRow(row);
    for (int c = 0; c < cells.size(); ++c) {
        auto* item = new QTableWidgetItem(cells[c]);
        if (size_t(c) < addresses.size() && addresses[size_t(c)]) {
            item->setData(AddressRole, QVariant::fromValue<qulonglong>(addresses[size_t(c)]));
            item->setToolTip(tr("Double-clic : afficher dans le CPU"));
        }
        if (color.isValid()) item->setForeground(color);
        table_->setItem(row, c, item);
    }
}

void LabTool::addMemoryRow(const QString& what, uint64_t address, const QString& without, const QString& with, const QColor& color)
{
    addRow({what, memoryPlace(address), without, with}, {address, address, address, address}, color);
    for (int c = 0; c < table_->columnCount(); ++c) {
        auto* item = table_->item(table_->rowCount() - 1, c);
        item->setData(DataRole, true);
        item->setToolTip(tr("Double-clic : afficher en mémoire"));
    }
}

QString LabTool::place(uint64_t address) const { return labquery::place(ws_, address); }

QString LabTool::memoryPlace(uint64_t address) const
{
    auto* dbg = ws_.debugger();
    if (const auto regs = dbg && ws_.stopped() ? dbg->registers(dbg->currentThread()) : std::nullopt; regs && address >= regs->rsp && address - regs->rsp < 0x4000)
        return QStringLiteral("%1+%2").arg(labquery::registerName(ws_, 7), hexa(address - regs->rsp));
    if (!ws_.isOpen() || !ws_.process().moduleAt(address)) return hexa(address);
    if (auto* sym = ws_.symbols())
        if (const auto hit = sym->variableAt(address)) return QString::fromStdString(hit->shortName) + (hit->offset ? QStringLiteral("+") + hexa(hit->offset) : QString());
    return QString::fromStdString(ws_.process().describeAddress(address));
}

QString LabTool::describe(const LabOutcome& o, uint64_t until) const
{
    if (until && o.end == LabEnd::Returned && o.pc == until) return tr("arrive à %1").arg(place(until));
    switch (o.end) {
    case LabEnd::Returned: return tr("renvoie %1").arg(hexa(o.result));
    case LabEnd::Crashed: return tr("plante (%1, adresse %2)").arg(labquery::signalName(o.signal), hexa(o.fault));
    case LabEnd::Blocked: return tr("est arrêtée avant l'appel système %1, qui agirait hors du Labo").arg(QString::fromStdString(o.syscallName));
    case LabEnd::Shared: return tr("est arrêtée avant d'écrire dans une mémoire partagée");
    case LabEnd::Timeout: return tr("ne se termine pas à temps (boucle, ou verrou tenu par un autre thread)");
    case LabEnd::Lost: break;
    }
    return tr("n'a pas pu être dupliquée");
}

// ---------------------------------------------------------------- que donne cet appel ?

namespace {

// Un littéral Lua, y compris si le texte contient des guillemets, une barre oblique ou un zéro.
QString luaLiteral(const QString& text)
{
    QString out = QStringLiteral("\"");
    for (QChar c : text) {
        if (c.unicode() < 32 || c.unicode() == 127) {
            out += QStringLiteral("\\x%1").arg(int(c.unicode()), 2, 16, QLatin1Char('0'));
        } else {
            if (c == '"' || c == '\\') out += QLatin1Char('\\');
            out += c;
        }
    }
    return out + QLatin1Char('"');
}

} // namespace

// « 73 65 73  ses » ; les octets au-delà de 16 sont coupés.
QString LabTool::bytesText(const std::vector<uint8_t>& bytes)
{
    QString code, text;
    const size_t n = std::min<size_t>(bytes.size(), 16);
    for (size_t i = 0; i < n; ++i) {
        code += (i ? QStringLiteral(" ") : QString()) + QString::number(bytes[i], 16).toUpper().rightJustified(2, QLatin1Char('0'));
        text += bytes[i] >= 32 && bytes[i] < 127 ? QChar::fromLatin1(char(bytes[i])) : QChar(QLatin1Char('.'));
    }
    return code + (bytes.size() > n ? QStringLiteral(" …") : QString()) + QStringLiteral("  ") + text;
}

// N'afficher comme texte qu'une chaîne UTF-8 lisible, terminée dans la zone relevée.
QString LabTool::returnedText(const std::vector<uint8_t>& memory)
{
    const auto end = std::find(memory.begin(), memory.end(), 0);
    if (end == memory.begin() || end == memory.end()) return {};
    const QByteArray raw(reinterpret_cast<const char*>(memory.data()), end - memory.begin());
    const QString text = QString::fromUtf8(raw);
    if (text.toUtf8() != raw) return {};
    for (QChar c : text)
        if (!c.isPrint() && !c.isSurrogate() && c != '\n' && c != '\t' && c != '\r') return {};
    return text;
}

std::optional<LabTool::CallSpec> LabTool::readCall()
{
    const auto at = functionAddress();
    if (!at) return std::nullopt;
    CallSpec call;
    call.function = *at;
    call.abi = labquery::abiAt(ws_, *at);
    QStringList args, options{QStringLiteral("timeout = %1").arg(kCallSeconds)};
    call.stackOnly = !stackOnly_->isHidden() && stackOnly_->isChecked();
    if (call.stackOnly) options << QStringLiteral("stack = true");
    for (int i = 0; i < callCount_->currentIndex(); ++i) {
        const auto& row = callRows_[size_t(i)];
        const int kind = row.kind->currentData().toInt();
        const QString text = row.value->text().trimmed();
        auto& a = call.args.emplace_back();
        if (kind == KindOutput) {
            if (call.outputSize) {
                answer(tr("Un seul tampon de sortie"), tr("Choisissez un autre type pour l'argument %1.").arg(i + 1), false);
                row.kind->setFocus();
                return std::nullopt;
            }
            a.kind = labquery::CallArgument::Output;
            call.outputSize = size_t(row.size->value());
            args << QStringLiteral("lab.output");
            options << QStringLiteral("out = %1").arg(call.outputSize);
        } else if (kind == KindAddress) {
            const auto address = labquery::resolve(ws_, text);
            if (!address) {
                answer(tr("Adresse introuvable"), tr("Argument %1 : donnez un symbole, un registre ou une adresse.").arg(i + 1), false);
                row.value->setFocus();
                return std::nullopt;
            }
            a.value = *address;
            // address() connaît les symboles et modules, mais pas les registres de l'arrêt.
            args << (ws_.resolve(text) == address ? QStringLiteral("address(%1)").arg(luaLiteral(text)) : hexa(*address));
        } else if (kind == KindNumber) {
            bool ok = false;
            const bool negative = text.startsWith('-');
            const int base = text.mid(negative ? 1 : 0).startsWith("0x", Qt::CaseInsensitive) ? 16 : 10;
            a.value = negative ? uint64_t(text.toLongLong(&ok, base)) : text.toULongLong(&ok, base);
            if (!ok) {
                answer(tr("Nombre illisible"), tr("« %1 » : un nombre décimal, ou hexadécimal précédé de 0x, est attendu.").arg(text), false);
                row.value->setFocus();
                return std::nullopt;
            }
            // Au-delà de INT64_MAX, un littéral décimal Lua deviendrait un flottant.
            args << (negative && int64_t(a.value) != INT64_MIN ? QString::number(int64_t(a.value))
                     : base == 16 || a.value > INT64_MAX ? hexa(a.value) : QString::number(a.value));
        } else {
            a.kind = labquery::CallArgument::Bytes;
            if (kind == KindText) {
                const QByteArray raw = row.value->text().toUtf8();
                a.bytes.assign(raw.begin(), raw.end());
                args << luaLiteral(row.value->text());
            } else {
                auto bytes = value(row.kind, row.value);
                if (!bytes) {
                    row.value->setFocus();
                    return std::nullopt;
                }
                a.bytes = std::move(bytes->bytes);
                QString literal = QStringLiteral("\"");
                for (uint8_t b : a.bytes) literal += QStringLiteral("\\x%1").arg(b, 2, 16, QLatin1Char('0'));
                args << literal + QLatin1Char('"');
            }
        }
        call.values << (kind == KindOutput ? tr("Sortie de %1 octets").arg(call.outputSize)
                        : kind == KindText ? args.last() : text);
        call.text.push_back(kind == KindText);
        if (!ws_.process().is64Bit() && a.kind == labquery::CallArgument::Number &&
            a.value > UINT32_MAX && (kind == KindAddress || !text.startsWith('-') || int64_t(a.value) < INT32_MIN)) {
            answer(tr("Nombre trop grand"), tr("L'argument %1 ne tient pas sur 32 bits.").arg(i + 1), false);
            row.value->setFocus();
            return std::nullopt;
        }
    }
    call.display = function_->text().trimmed() + QLatin1Char('(') + call.values.join(", ") + QLatin1Char(')');
    call.lua = QStringLiteral("return lab.call(%1, {%2}, {%3})").arg(luaLiteral(function_->text().trimmed()), args.join(", "), options.join(", "));
    return call;
}

void LabTool::showMemoryChanges(const std::vector<LabDifference>& differences, bool& cut)
{
    const uint64_t mask = ws_.process().is64Bit() ? 7 : 3;
    for (const auto& d : differences) {
        if (auto* sym = ws_.symbols(); sym && sym->importAt(d.address & ~mask)) continue;
        for (size_t pos = 0; pos < d.with.size(); pos += 16) {
            if (table_->rowCount() >= 500) { cut = true; break; }
            const size_t end = std::min(pos + 16, d.with.size());
            addMemoryRow(tr("Mémoire"), d.address + pos, bytesText({d.without.begin() + pos, d.without.begin() + end}),
                         bytesText({d.with.begin() + pos, d.with.begin() + end}));
        }
    }
}

LabTool::Job LabTool::callJob()
{
    clearCallResult();
    auto call = readCall();
    if (!call) {
        callInputError_ = true;
        return {};
    }
    if (reference_) return compareCallsJob(*reference_, std::move(*call));
    const int kind = callReturn_->currentData().toInt();
    return [this, call = std::move(*call), kind](Lab& lab, const LabProgress&) -> Answer {
        labquery::CallSetup setup(lab, call.function, call.abi, call.outputSize);
        for (const auto& a : call.args)
            if (!setup.append(a)) return [this] { answer(tr("Arguments trop volumineux"), tr("Réduisez la taille des textes ou des blocs d'octets."), false); };
        setup.run.limits.milliseconds = kCallSeconds * 1000;
        setup.run.readResult = kind == AutoReturn ? 256 : 0;
        setup.run.changes = true;
        auto out = lab.run(setup.run);
        // Les copies des arguments sont présentées séparément, sans liens vers ces adresses temporaires.
        std::erase_if(out.pages, [&](const LabPage& p) { return p.address >= lab.input() && p.address < lab.output() + Lab::kBuffer; });
        auto differences = labDifferences({}, out, 501);
        out.pages.clear();
        out.mapped.clear();
        return [this, kind, call, out = std::move(out), buffers = std::move(setup.buffers), differences = std::move(differences)] {
            if (out.end != LabEnd::Lost) lastCall_ = call;
            const bool returned = out.end == LabEnd::Returned;
            QString verdict, detail;
            if (!returned) {
                verdict = tr("La fonction %1").arg(describe(out));
                if (out.pc) detail = tr("Arrêt dans %1.").arg(place(out.pc));
            } else if (kind == VoidReturn) {
                verdict = tr("Appel terminé");
            } else {
                const QString decimal = kind == IntReturn ? QString::number(int32_t(out.result)) : QString::number(out.result);
                verdict = tr("Retour : %1 (%2)").arg(decimal, hexa(kind == IntReturn ? uint32_t(out.result) : out.result));
                if (const QString text = returnedText(out.resultMemory); !text.isEmpty())
                    detail = tr("Texte à l'adresse renvoyée : « %1 »").arg(text.left(120) + (text.size() > 120 ? QStringLiteral("…") : QString()));
            }
            setColumns({tr("Quoi"), tr("Où"), tr("Avant"), tr("Après")});
            bool cut = out.pagesCut;
            for (size_t k = 0; k < buffers.size() && k < out.memory.size(); ++k) {
                const size_t index = buffers[k];
                const auto& a = call.args[index];
                const bool output = a.kind == labquery::CallArgument::Output;
                const auto& now = out.memory[k];
                const QString name = tr("Argument %1").arg(index + 1);
                const QString what = output ? tr("Tampon de sortie") : tr("Entrée");
                if (now.empty() && (output || !a.bytes.empty())) {
                    addRow({what, name, QStringLiteral("—"), tr("Illisible")}, {});
                    continue;
                }
                // Même une modification au-delà des premiers octets doit être visible.
                const int start = table_->rowCount();
                for (size_t pos = 0; pos < now.size(); pos += 16) {
                    const size_t n = std::min<size_t>(16, now.size() - pos);
                    const auto first = now.begin() + pos;
                    if (output ? std::all_of(first, first + n, [](uint8_t b) { return !b; }) : std::equal(first, first + n, a.bytes.begin() + pos)) continue;
                    if (table_->rowCount() >= 500) { cut = true; break; }
                    const auto before = output ? std::vector<uint8_t>(n) : std::vector<uint8_t>(a.bytes.begin() + pos, a.bytes.begin() + pos + n);
                    addRow({what, pos ? name + QStringLiteral("+") + hexa(pos) : name, bytesText(before), bytesText({first, first + n})}, {}, theme::Accent);
                }
                if (output && start == table_->rowCount() && !cut)
                    addRow({what, name, tr("Tout à zéro"), tr("Tout à zéro")}, {});
            }
            showMemoryChanges(differences, cut);
            if (cut) detail += QStringLiteral(" ") + tr("Le relevé de mémoire est incomplet.");
            if (!table_->rowCount()) table_->hide();
            else table_->resizeColumnsToContents();
            answer(verdict, detail.trimmed(), returned);
        };
    };
}

// ---------------------------------------------------------------- que calcule cette fonction ?

LabTool::Job LabTool::formulaJob()
{
    const auto t = target();
    if (!t) return {};
    const int n = arguments_->value();
    return [this, t = *t, n](Lab& lab, const LabProgress& progress) -> Answer {
        const auto law = labFormula(lab, t.start, n, labConstants(lab, t.start, t.end - t.start), t.abi, progress);
        return [this, law, n] {
            const LabFormula& f = law.formula;
            if (law.end != LabEnd::Returned) {
                answer(tr("La fonction ne se laisse pas appeler avec des nombres"),
                       tr("Avec l'un des essais, elle %1. Elle attend peut-être un pointeur plutôt qu'un nombre.").arg(describe(law.failure)), false);
                return;
            }
            static const QString names[] = {QStringLiteral("x"), QStringLiteral("y"), QStringLiteral("z")};
            QStringList args, unused;
            for (int i = 0; i < n; ++i) {
                args << names[i];
                if (size_t(i) < f.used.size() && !f.used[size_t(i)]) unused << names[i];
            }
            QString extra;
            if (!unused.isEmpty() && unused.size() < n) extra = QLatin1Char('\n') + tr("Sans effet : %1.").arg(unused.join(QStringLiteral(", ")));
            if (!f.text.empty()) {
                answer(QStringLiteral("f(%1) = %2").arg(args.join(QStringLiteral(", ")), QString::fromStdString(f.text)),
                       tr("Calcul sur %1 bits, vérifié sur %2 valeurs : très probable, mais pas démontré.").arg(f.bits).arg(qulonglong(f.checks)) + extra, true);
            } else if (f.linear) {
                answer(tr("Un mélange de bits par XOR"),
                       tr("Chaque bit du résultat est un XOR de certains bits de l'entrée : c'est le cas des CRC, des générateurs xorshift et des permutations de bits. "
                          "Pas de formule plus courte trouvée.") + extra, true);
            } else if (f.avalanche > 0.35) {
                answer(tr("Cela ressemble à un hachage ou à un chiffrement"),
                       tr("Changer un seul bit de l'entrée change en moyenne %1 % des bits du résultat. Pas de formule courte.").arg(qRound(f.avalanche * 100)) + extra, true);
            } else {
                answer(tr("Pas de formule courte"),
                       tr("%1 essais faits. La fonction a peut-être plusieurs cas, une table, ou un état en mémoire.").arg(qulonglong(f.checks)) + extra, false);
            }
        };
    };
}

// ---------------------------------------------------------------- où agit chaque octet ?

std::optional<LabTool::Entry> LabTool::entry()
{
    Entry e;
    e.here = influenceFrom_->currentIndex() == 1;
    e.order = influenceOrder_->currentIndex();
    if (e.here) {
        const auto at = labquery::resolve(ws_, influenceAddress_->text()); // registres compris
        e.size = size_t(influenceSize_->value());
        e.input.resize(e.size);
        if (!at || !ws_.process().readExact(*at, e.input.data(), e.size)) {
            answer(tr("Adresse illisible"), tr("« %1 » : donnez l'adresse des octets à étudier, ou le registre qui la contient.").arg(influenceAddress_->text()), false);
            return std::nullopt;
        }
        e.address = *at;
        const auto s = stopAddress();
        if (!s) return std::nullopt;
        e.stop = *s;
        const auto regs = ws_.debugger()->registers(ws_.debugger()->currentThread());
        if (!regs) return std::nullopt;
        e.target = labquery::target(ws_, regs->rip);
        e.registers = *regs;
        return e;
    }
    const auto f = target();
    if (!f) return std::nullopt;
    e.target = *f;
    const auto v = value(influenceKind_, influenceValue_);
    if (!v) return std::nullopt;
    e.input = v->bytes;
    e.size = e.input.size();
    if (e.size > 1024) {
        answer(tr("Entrée trop longue"), tr("1 024 octets au plus."), false);
        return std::nullopt;
    }
    return e;
}

void LabTool::Entry::prepare(const Lab& lab, LabCompareSetup& setup) const
{
    LabRun& run = setup.run;
    if (here) {
        run.until = stop.until;
        run.orUntil = stop.orUntil;
        setup.address = address;
        setup.input = input;
        // Un QString ou un std::string, ou ses caractères : c'est le texte qui est étudié.
        if (auto s = labFindString(lab, registers, address)) {
            setup.address = s->data;
            setup.input = std::move(s->bytes);
            setup.unit = s->unit;
            setup.refs = std::move(s->refs);
        }
        return;
    }
    if (order >= 3) {
        labquery::buildString(lab, setup, target.start, target.abi, input, order == 3 ? labquery::InputForm::QtString : labquery::InputForm::StdString);
        return;
    }
    setup.address = lab.input();
    setup.input = input;
    setup.lengthArgument = order == 2 ? 2 : 1;
    run.call = LabCall{target.start, {}, target.abi};
    if (order == 2) run.call->args = {lab.output(), lab.input(), size};
    else run.call->args = {lab.input(), size, lab.output()};
    if (order) run.read = {{lab.output(), std::max<size_t>(64, size * 2)}};
}

LabTool::Job LabTool::influenceJob()
{
    const auto e = entry();
    if (!e) return {};
    return [this, e = *e](Lab& lab, const LabProgress& progress) -> Answer {
        LabCompareSetup setup;
        e.prepare(lab, setup);
        if (!e.here) setup.run.writes.push_back({setup.address, setup.input});
        const auto map = labInfluence(lab, setup.run, setup.address, setup.input.size(), progress);
        return [this, map, here = e.here, chosen = e.stop.chosen ? e.stop.until : 0] {
            if (!map) {
                answer(tr("Expérience impossible"), tr("L'exécution de référence n'a pas pu être suivie."), false);
                return;
            }
            ws_.setLabMarks(labquery::marks(*map));
            size_t active = 0, inert = 0;
            setColumns({tr("Octet"), tr("Valeur"), tr("Lu par"), tr("Premier effet"), tr("Ce qui change"), tr("Saut basculé"), tr("Résultat")});
            for (const LabInfluence& b : map->bytes) {
                QString change = QStringLiteral("—");
                if (b.effectRegister == 16) change = tr("drapeaux");
                else if (b.effectRegister >= 0)
                    change = QStringLiteral("%1 : %2 → %3").arg(labquery::registerName(ws_, b.effectRegister), hexa(b.effectBefore), hexa(b.effectAfter));
                active += b.changesResult;
                const bool none = !b.effectAt && !b.changesResult;
                inert += none;
                addRow({QString::number(b.index), byteText(b.value), place(b.readAt), place(b.effectAt), change, place(b.branchAt),
                        b.changesResult ? (b.outcome.end == LabEnd::Returned && b.outcome.pc == map->base.pc && b.outcome.result == map->base.result ? tr("sortie différente")
                                                                                                                                     : chosen && b.outcome.pc == chosen && map->base.pc == chosen
                                             ? QStringLiteral("%1 = %2").arg(labquery::registerName(ws_, 0), hexa(b.outcome.result))
                                             : describe(b.outcome, chosen))
                                        : tr("inchangé")},
                       {0, 0, b.readAt, b.effectAt, b.effectAt, b.branchAt, 0}, b.changesResult ? theme::Accent : none ? theme::surfaces().TextFaint : QColor());
            }
            table_->resizeColumnsToContents();
            answer(tr("Octets qui changent le résultat : %1 sur %2").arg(qulonglong(active)).arg(qulonglong(map->bytes.size())),
                   tr("Sans changement, la fonction %1 (%L2 instructions). Octets sans aucun effet avec les valeurs essayées : %3.")
                       .arg(describe(map->base, chosen))
                       .arg(qulonglong(map->base.steps)).arg(qulonglong(inert)) +
                       (here && map->base.end == LabEnd::Blocked ? QLatin1Char('\n') + tr("Pour un résultat plus net, choisissez dans « S'arrêter à » une adresse avant %1.").arg(place(map->base.fault)) : QString()) +
                       (ws_.labMarks().empty() ? QString() : QLatin1Char('\n') + tr("Les instructions touchées sont marquées dans le CPU (clic droit pour effacer).")),
                   active > 0);
        };
    };
}

// ---------------------------------------------------------------- quelle entrée va le plus loin ?

LabTool::Job LabTool::climbJob()
{
    const auto t = target();
    if (!t) return {};
    std::vector<uint8_t> alphabet;
    const int choice = climbAlphabet_->currentIndex();
    for (int c = choice == 3 ? 1 : 32; c < (choice == 3 ? 256 : 127); ++c) {
        const bool digit = c >= '0' && c <= '9', letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        if (choice == 0 || choice == 3 || digit || (choice == 1 && letter)) alphabet.push_back(static_cast<uint8_t>(c));
    }
    const size_t length = size_t(climbLength_->value());
    LabCompareSetup scope;
    labquery::comparisonScope(ws_, *t, scope);
    return [this, t = *t, alphabet, length, scope](Lab& lab, const LabProgress& progress) -> Answer {
        auto show = [](const LabClimb& c) {
            QString s;
            for (size_t i = 0; i < c.input.size(); ++i)
                s += !c.decided[i] ? QStringLiteral("·") : c.input[i] >= 32 && c.input[i] < 127 ? QString(QChar::fromLatin1(char(c.input[i])))
                                                                                             : QStringLiteral("\\x%1").arg(c.input[i], 2, 16, QLatin1Char('0'));
            return s;
        };
        const auto climb = labClimb(lab, t.start, t.start, t.end, length, alphabet, t.abi, progress, [this, show](const LabClimb& c) {
            QMetaObject::invokeMethod(this, [this, text = show(c)] { if (running_) answer(text, {}, false); }, Qt::QueuedConnection);
        });
        // Rien à voir caractère par caractère : la comparaison se fait sans doute par blocs.
        std::optional<LabComparisons> blocks;
        if (climb && (climb->input.empty() || std::count(climb->decided.begin(), climb->decided.end(), false))) {
            LabCompareSetup setup = scope;
            setup.address = lab.input();
            setup.input = climb->input.empty() ? std::vector<uint8_t>{'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'} : climb->input;
            setup.lengthArgument = 1;
            setup.run.call = LabCall{t.start, {lab.input(), setup.input.size()}, t.abi};
            blocks = labCompare(lab, setup, progress);
        }
        return [this, climb, show, blocks] {
            if (blocks && !blocks->list.empty()) {
                showComparisons(*blocks, 0, tr("Les caractères ne se devinent pas un par un ; voici à quoi la fonction compare l'entrée."));
                return;
            }
            if (!climb) {
                answer(tr("Expérience impossible"), tr("La fonction n'a pas pu être exécutée dans un double."), false);
                return;
            }
            if (climb->input.empty()) {
                answer(tr("Longueur introuvable"), tr("Aucune longueur de 1 à 64 ne change le chemin suivi. Indiquez-la si vous la connaissez."), false);
                return;
            }
            const size_t known = size_t(std::count(climb->decided.begin(), climb->decided.end(), true));
            if (!known) {
                answer(tr("Aucun octet ne se laisse deviner"),
                       tr("Longueur %1 : aucun caractère ne change à lui seul le chemin suivi. L'entrée est sans doute comparée d'un bloc ou hachée, "
                          "ou la fonction ne sort pas au premier caractère faux.").arg(qulonglong(climb->input.size())), false);
                return;
            }
            setColumns({tr("Octet"), tr("Valeur"), tr("Trouvé")});
            for (size_t i = 0; i < climb->input.size(); ++i)
                addRow({QString::number(i), climb->decided[i] ? byteText(climb->input[i]) : QStringLiteral("—"),
                        climb->decided[i] ? tr("oui") : tr("non : tous les caractères suivent le même chemin")},
                       {}, climb->decided[i] ? QColor() : theme::surfaces().TextFaint);
            table_->resizeColumnsToContents();
            answer(show(*climb),
                   tr("Octets trouvés : %1 sur %2. Avec une entrée quelconque, la fonction %3 ; avec celle-ci, elle %4.")
                       .arg(qulonglong(known)).arg(qulonglong(climb->input.size())).arg(describe(climb->before), describe(climb->after)),
                   known == climb->input.size());
        };
    };
}

// ---------------------------------------------------------------- quelle fonction transforme ceci en cela ?

LabTool::Job LabTool::findJob()
{
    const auto an = findModule_->currentIndex() >= 0 ? ws_.analysis(findModule_->currentData().toULongLong()) : nullptr;
    if (!an) {
        answer(tr("Aucun module analysé"), tr("Lancez d'abord l'analyse (page Analyse) : elle donne la liste des fonctions."), false);
        return {};
    }
    std::vector<LabExample> examples;
    for (size_t i = 0; i < examples_.size(); ++i) {
        const ExampleRow& row = examples_[i];
        if (i && row.in->text().isEmpty() && row.out->text().isEmpty()) continue;
        const auto in = value(row.inKind, row.in);
        if (!in) return {};
        const auto out = value(row.outKind, row.out);
        if (!out) return {};
        if (!examples.empty() && (in->number != examples[0].in.number || out->number != examples[0].out.number)) {
            answer(tr("Exemples de natures différentes"), tr("Tous les exemples doivent avoir le même type d'entrée et de résultat."), false);
            return {};
        }
        examples.push_back({*in, *out});
    }
    std::vector<uint64_t> extra;
    for (const QString& s : findExtra_->text().split(QRegularExpression(QStringLiteral("[\\s,;]+")), Qt::SkipEmptyParts)) {
        bool ok = false;
        const uint64_t v = s.startsWith(QLatin1Char('-')) ? static_cast<uint64_t>(s.toLongLong(&ok, 0)) : s.toULongLong(&ok, 0);
        if (!ok) {
            answer(tr("Nombre illisible"), tr("« %1 » : un nombre décimal, ou hexadécimal précédé de 0x, est attendu.").arg(s), false);
            return {};
        }
        extra.push_back(v);
    }
    const std::vector<uint64_t> functions = labquery::candidates(*an);
    const LabAbi abi = labquery::abiAt(ws_, an->module.base);
    return [=, this](Lab& lab, const LabProgress& progress) -> Answer {
        const auto found = labFindFunctions(lab, functions, examples, extra, abi, progress);
        const bool number = examples[0].in.number, single = examples.size() == 1;
        return [this, found, number, single, total = functions.size()] {
            if (found.empty()) {
                answer(tr("Aucune fonction ne convient"),
                       tr("%L1 fonctions essayées. Celle que vous cherchez prend peut-être d'autres arguments (objet, contexte), se trouve dans un autre module, "
                          "ou fait un appel système.").arg(qulonglong(total)), false);
                return;
            }
            setColumns({tr("Fonction"), tr("Appel"), tr("Où est le résultat"), tr("Adresse")});
            for (const LabMatch& m : found) {
                QStringList args;
                for (const auto& [kind, v] : m.args)
                    args << (kind == LabArg::Input ? (number ? tr("nombre") : tr("entrée")) : kind == LabArg::Length ? tr("longueur") : kind == LabArg::Output ? tr("sortie") : hexa(v));
                const QString where = m.where == LabMatch::Where::Result          ? tr("valeur renvoyée")
                                      : m.where == LabMatch::Where::ResultSwapped ? tr("valeur renvoyée, octets inversés")
                                      : m.where == LabMatch::Where::Output        ? tr("tampon de sortie")
                                      : m.where == LabMatch::Where::InPlace       ? tr("entrée, modifiée sur place")
                                                                                  : tr("mémoire désignée par la valeur renvoyée");
                addRow({place(m.function), QStringLiteral("f(%1)").arg(args.join(QStringLiteral(", "))), where, hexa(m.function)},
                       {m.function, m.function, m.function, m.function});
            }
            table_->resizeColumnsToContents();
            const QString hint = single && found.size() > 1 ? tr("Ajoutez un deuxième exemple pour écarter les coïncidences.") : QString();
            answer(found.size() == 1 ? place(found[0].function) : tr("%1 fonctions conviennent").arg(qulonglong(found.size())),
                   hint.isEmpty() ? tr("%L1 fonctions essayées.").arg(qulonglong(total)) : hint, true);
        };
    };
}

// ---------------------------------------------------------------- à quoi l'entrée est-elle comparée ?

LabTool::Job LabTool::compareJob()
{
    const auto e = entry();
    if (!e) return {};
    LabCompareSetup scope;
    labquery::comparisonScope(ws_, e->target, scope);
    return [this, e = *e, scope](Lab& lab, const LabProgress& progress) -> Answer {
        LabCompareSetup setup = scope;
        e.prepare(lab, setup);
        const auto found = labCompare(lab, setup, progress);
        return [this, found, chosen = e.stop.chosen ? e.stop.until : 0] {
            if (!found) answer(tr("Expérience impossible"), tr("La fonction n'a pas pu être exécutée dans un double."), false);
            else showComparisons(*found, chosen);
        };
    };
}

void LabTool::showComparisons(const LabComparisons& found, uint64_t chosen, const QString& note)
{
    if (found.list.empty()) {
        answer(tr("Aucune comparaison trouvée"),
               tr("La fonction ne teste l'égalité d'aucune valeur qui dépend de ces octets. La comparaison se fait peut-être dans une bibliothèque, ou seulement plus tard dans le programme."), false);
        return;
    }
    const size_t unit = found.unit;
    auto bytes = [unit](const std::vector<uint8_t>& raw) {
        const auto b = labNarrow(raw, unit);
        if (b != raw) return QStringLiteral("« %1 »").arg(QString::fromUtf8(reinterpret_cast<const char*>(b.data()), qsizetype(b.size())).left(200));
        const bool text = std::all_of(b.begin(), b.end(), [](uint8_t c) { return c >= 32 && c < 127; });
        return text && !b.empty() ? QStringLiteral("« %1 »").arg(QString::fromLatin1(reinterpret_cast<const char*>(b.data()), qsizetype(std::min<size_t>(b.size(), 200)))) : bytesText(b);
    };
    auto length = [](const std::vector<uint8_t>& b) { return QString::number(b[0] | b[1] << 8); };
    bool mixed = false;
    setColumns({tr("Où"), unit == 2 ? tr("Caractères de l'entrée") : tr("Octets de l'entrée"), tr("Valeur présentée"), tr("Valeur attendue")});
    for (const LabComparison& c : found.list) {
        if (c.length) {
            addRow({place(c.at), tr("longueur"), length(c.value), length(c.expected)}, {c.at});
            continue;
        }
        const size_t n = c.value.size() / unit, first = c.offset.value_or(0) / unit;
        QString which;
        if (c.offset) which = n <= 1 ? QString::number(first) : tr("%1 à %2").arg(first).arg(first + n - 1);
        else if (c.from.empty()) which = tr("calculée");
        else which = c.from.size() == 1 ? tr("calculée depuis l'octet %1").arg(c.from[0]) : tr("calculée depuis %1 octets").arg(c.from.size());
        mixed = mixed || (!c.offset && !c.solved);
        addRow({place(c.at), which, bytes(c.value), bytes(c.expected)}, {c.at}, c.offset || c.solved ? theme::Accent : QColor());
    }
    table_->resizeColumnsToContents();
    for (int c = 0; c < table_->columnCount(); ++c) table_->setColumnWidth(c, std::min(table_->columnWidth(c), 420));

    size_t known = 0;
    QString shown;
    for (size_t i = 0; i + unit <= found.input.size(); i += unit) {
        const unsigned c = found.input[i] | (unit == 2 ? found.input[i + 1] << 8 : 0);
        known += found.decided[i];
        shown += !found.decided[i] ? QStringLiteral("·") : (c >= 32 && c < 127) || (unit == 2 && QChar(char16_t(c)).isPrint()) ? QString(QChar(char16_t(c))) : QStringLiteral("\\x%1").arg(c, 2, 16, QLatin1Char('0'));
    }
    QStringList detail;
    if (!note.isEmpty()) detail << note;
    if (known)
        detail << tr("Avec l'entrée de départ, la fonction %1 ; avec celle-ci, elle %2. Caractères trouvés : %3 sur %4.")
                      .arg(describe(found.before, chosen), describe(found.after, chosen)).arg(known).arg(found.input.size() / unit);
    if (mixed) detail << tr("Une valeur calculée à partir de plusieurs octets mélangés (hachage, somme) est montrée, mais l'entrée qui la donne n'est pas cherchée.");
    answer(known ? shown : found.list.size() == 1 ? tr("Une comparaison dépend de l'entrée") : tr("%1 comparaisons dépendent de l'entrée").arg(found.list.size()),
           detail.join(QLatin1Char('\n')), known && found.resultChanged);
}

// ---------------------------------------------------------------- et si… ?

LabTool::Job LabTool::whatIfJob()
{
    LabRun run;
    run.changes = true;
    run.limits.milliseconds = 3000;
    QStringList changes;
    for (const ChangeRow& row : changes_) {
        const QString where = row.place->currentText().trimmed();
        if (where.isEmpty() && row.value->text().isEmpty()) continue;
        const auto family = labquery::generalRegister(ws_, where.toLower().toStdString());
        const int kind = family ? int(KindInt64) : row.kind->currentData().toInt();
        std::vector<uint8_t> bytes;
        if (kind >= KindInt8) {
            // Nombre, ou adresse connue par son nom.
            const QString text = row.value->text().trimmed();
            bool ok = false;
            uint64_t v = text.startsWith(QLatin1Char('-')) ? static_cast<uint64_t>(text.toLongLong(&ok, 0)) : text.toULongLong(&ok, 0);
            if (!ok)
                if (const auto a = text.isEmpty() ? std::nullopt : labquery::resolve(ws_, text)) {
                    v = *a;
                    ok = true;
                }
            if (!ok) {
                answer(tr("Nombre illisible"), tr("« %1 » : un nombre décimal, ou hexadécimal précédé de 0x, est attendu.").arg(text), false);
                return {};
            }
            if (family) {
                run.registers.push_back({*family, v});
                changes << QStringLiteral("%1 = %2").arg(where, hexa(v));
                continue;
            }
            const size_t size = size_t(1) << (kind - KindInt8);
            const auto high = size == 8 ? 0 : static_cast<int64_t>(v) >> (size * 8 - 1);
            if (size < 8 && high != 0 && high != 1 && high != -1) {
                answer(tr("Nombre trop grand"), tr("%1 ne tient pas dans un entier de %2 bits.").arg(text).arg(size * 8), false);
                return {};
            }
            for (size_t i = 0; i < size; ++i) bytes.push_back(static_cast<uint8_t>(v >> (8 * i)));
        } else if (kind == KindHex) {
            const auto v = value(row.kind, row.value);
            if (!v) return {};
            bytes = v->bytes;
        } else {
            const QByteArray b = row.value->text().toUtf8();
            bytes.assign(b.begin(), b.end());
            if (kind == KindTextZero) bytes.push_back(0);
            if (bytes.empty()) {
                answer(tr("Entrée vide"), tr("Il faut au moins un octet."), false);
                return {};
            }
        }
        const auto at = labquery::resolve(ws_, where);
        std::vector<uint8_t> probe(bytes.size());
        if (!at || !ws_.process().readExact(*at, probe.data(), probe.size())) {
            answer(tr("Adresse illisible"), tr("« %1 » : donnez un registre, une adresse lisible ou un nom connu.").arg(where), false);
            return {};
        }
        run.writes.push_back({*at, bytes});
        changes << QStringLiteral("[%1] = %2").arg(where, kind >= KindInt8 || kind == KindHex ? row.value->text().trimmed() : QStringLiteral("« %1 »").arg(row.value->text()));
    }
    const auto stop = stopAddress();
    if (!stop) return {};
    run.until = stop->until;
    run.orUntil = stop->orUntil;
    const auto regs = ws_.debugger()->registers(ws_.debugger()->currentThread());
    if (!regs) return {};
    const Target t = labquery::target(ws_, regs->rip);
    return [=, this](Lab& lab, const LabProgress& progress) -> Answer {
        struct Found {
            std::optional<LabWhatIf> w;
            std::vector<LabDifference> differences;
            std::vector<LabText> texts, textsWithout;
        };
        auto f = std::make_shared<Found>();
        f->w = labWhatIf(lab, run, t.start, t.end, progress);
        const bool modified = !changes.isEmpty();
        if (f->w) {
            const LabOutcome& last = modified ? f->w->with : f->w->without;
            f->differences = labDifferences(modified ? f->w->without : LabOutcome{}, last);
            f->texts = labTexts(last);
            if (modified) f->textsWithout = labTexts(f->w->without);
            // Les pages relevées ne servent plus.
            f->w->with.pages.clear();
            f->w->without.pages.clear();
        }
        return [this, f, changes, modified, chosen = stop->chosen ? stop->until : 0] {
            if (!f->w) {
                answer(tr("Expérience impossible"), tr("La fonction n'a pas pu être exécutée dans un double."), false);
                return;
            }
            const LabOutcome &without = f->w->without, &with = modified ? f->w->with : without;
            // Adresse d'une fonction importée, rangée à son premier appel : travail du chargeur, pas du programme.
            if (auto* sym = ws_.symbols())
                std::erase_if(f->differences, [&](const LabDifference& d) { return sym->importAt(d.address & ~uint64_t(ws_.process().is64Bit() ? 7 : 3)).has_value(); });
            // À une adresse choisie, les registres en disent plus que rax seul.
            const bool arrived = chosen && with.end == LabEnd::Returned && with.pc == chosen && (!modified || without.pc == chosen);
            const bool sameEnd = with.end == without.end && with.pc == without.pc && with.fault == without.fault && (arrived || with.end != LabEnd::Returned || with.result == without.result);
            setColumns(modified ? QStringList{tr("Quoi"), tr("Où"), tr("Sans le changement"), tr("Avec le changement")} : QStringList{tr("Quoi"), tr("Où"), tr("À l'arrêt"), tr("À la fin")});
            if (f->w->branchAt)
                addRow({tr("Saut basculé"), place(f->w->branchAt), place(f->w->goesWithout), place(f->w->goesWith)},
                       {f->w->branchAt, f->w->branchAt, f->w->goesWithout, f->w->goesWith}, theme::Accent);
            // Un même texte recopié à plusieurs endroits ne compte qu'une fois ; d'abord ceux que le changement fait apparaître.
            QSet<QString> known, seen;
            for (const LabText& x : f->textsWithout) known.insert(QString::fromStdString(x.text));
            int texts = 0, fresh = 0;
            for (const bool only : {true, false})
                for (const LabText& x : f->texts) {
                    const QString text = QString::fromStdString(x.text);
                    const bool common = known.contains(text);
                    if (common == only || seen.contains(text)) continue;
                    seen.insert(text);
                    QString shown = text.left(200);
                    shown.replace(QLatin1Char('\n'), QStringLiteral("\\n")).replace(QLatin1Char('\t'), QStringLiteral("\\t"));
                    shown = QStringLiteral("« %1 »").arg(shown);
                    addMemoryRow(tr("Texte écrit"), x.address, common ? shown : QStringLiteral("—"), shown, modified && !common ? theme::Accent : QColor());
                    ++texts;
                    fresh += !common;
                }
            int registers = 0;
            if (arrived && modified)
                for (int r = 0; r < 16; ++r)
                    if (with.registers[size_t(r)] != without.registers[size_t(r)]) {
                        addRow({tr("Registre"), labquery::registerName(ws_, r), hexa(without.registers[size_t(r)]), hexa(with.registers[size_t(r)])}, {});
                        ++registers;
                    }
            for (const LabDifference& d : f->differences) addMemoryRow(tr("Mémoire"), d.address, bytesText(d.without), bytesText(d.with));
            table_->resizeColumnsToContents();
            for (int c = 0; c < table_->columnCount(); ++c) table_->setColumnWidth(c, std::min(table_->columnWidth(c), 420));
            if (!table_->rowCount()) table_->hide();

            const bool same = sameEnd && !f->w->branchAt && !fresh && !registers && f->differences.empty();
            QString detail;
            if (modified) {
                detail = tr("Sans le changement, la fonction %1. Avec %2, elle %3.").arg(describe(without, chosen), changes.join(QStringLiteral(", ")), describe(with, chosen));
            } else {
                detail = tr("Textes écrits : %1. Zones de mémoire modifiées : %2.").arg(texts).arg(f->differences.size());
            }
            if (with.end == LabEnd::Blocked)
                detail += QLatin1Char('\n') + tr("L'essai s'arrête avant l'appel système : le tableau montre l'état à ce moment. Pour l'arrêter plus tôt, remplissez « S'arrêter à ».");
            else if (chosen && with.end == LabEnd::Returned && with.pc != chosen)
                detail += QLatin1Char('\n') + tr("Le programme ne passe pas par %1.").arg(place(chosen));
            if (with.pagesCut || without.pagesCut) detail += QLatin1Char('\n') + tr("Beaucoup de mémoire a changé : le tableau est incomplet.");
            const QString ending = describe(with, chosen);
            answer(!modified ? tr("Depuis l'arrêt, la fonction %1").arg(ending)
                   : same    ? tr("Ce changement n'a aucun effet visible")
                   : sameEnd ? tr("Même fin, mais pas le même contenu")
                             : tr("Ce changement modifie la suite : la fonction %1").arg(ending),
                   detail, modified && !same);
        };
    };
}

QWidget* createLabTool(Workspace& ws) { return new LabTool(ws); }
