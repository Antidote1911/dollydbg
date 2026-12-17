#include "labtool.h"
#include "crack.h"

#include "analysis.hpp"
#include "debugger.hpp"
#include "process.hpp"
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
enum ValueKind { KindText, KindHex, KindNumber, KindTextZero, KindInt8, KindInt16, KindInt32, KindInt64 };

QString hexa(uint64_t v) { return QStringLiteral("0x") + QString::number(v, 16).toUpper(); }

// Caractère imprimable, sinon son code.
QString byteText(uint8_t b)
{
    const QString code = QString::number(b, 16).toUpper().rightJustified(2, QLatin1Char('0'));
    return b > 32 && b < 127 ? QStringLiteral("%1  %2").arg(code, QChar::fromLatin1(char(b))) : code;
}

// « 73 65 73  ses » ; les octets au-delà de 16 sont coupés.
QString bytesText(const std::vector<uint8_t>& bytes)
{
    QString code, text;
    const size_t n = std::min<size_t>(bytes.size(), 16);
    for (size_t i = 0; i < n; ++i) {
        code += (i ? QStringLiteral(" ") : QString()) + QString::number(bytes[i], 16).toUpper().rightJustified(2, QLatin1Char('0'));
        text += bytes[i] >= 32 && bytes[i] < 127 ? QChar::fromLatin1(char(bytes[i])) : QChar(QLatin1Char('.'));
    }
    return code + (bytes.size() > n ? QStringLiteral(" …") : QString()) + QStringLiteral("  ") + text;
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
    };
    questions_ = new QButtonGroup(this);
    questions_->setExclusive(true);
    auto* grid = new QGridLayout;
    grid->setSpacing(6);
    for (int i = 0; i < 7; ++i) {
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
        if (i == Crack) grid->addWidget(b, 0, 0, 1, 2); // la question du débutant, en premier
        else grid->addWidget(b, i / 2 + 1, i % 2);
    }
    lay->addLayout(grid);
    intro_ = note({});
    lay->addWidget(intro_);

    // Fonction étudiée (toutes les questions sauf la dernière).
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
        if (function_->text() == proposed_) function_->clear();
        proposed_.clear();
        // Adresses de l'ancien programme.
        stop_->clear();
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
        setFunction(a);
        if (questions_->checkedId() == Find || questions_->checkedId() == WhatIf) ask(Formula);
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

void LabTool::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    QTimer::singleShot(0, this, &LabTool::proposeFunction);
}

void LabTool::proposeFunction()
{
    if (running_ || !isVisible() || !ws_.stopped() || !ws_.codeCursor()) return;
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
}

bool LabTool::fromStop() const
{
    return question_ == WhatIf || (formOf(question_) == Influence && influenceFrom_->currentIndex() == 1);
}

void LabTool::refreshRows()
{
    functionRow_->setVisible(question_ != Find && question_ != Crack && !fromStop());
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
    if (!ws_.isOpen()) return;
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
}

std::optional<LabTool::Target> LabTool::target()
{
    const QString text = function_->text().trimmed();
    if (text.isEmpty()) {
        answer(tr("Quelle fonction ?"), tr("Tapez son nom ou son adresse, ou faites un clic droit sur elle dans le CPU ou la liste des fonctions."), false);
        function_->setFocus();
        return std::nullopt;
    }
    const auto a = ws_.resolve(text);
    if (!a) {
        answer(tr("Fonction introuvable"), tr("« %1 » n'est ni un nom connu ni une adresse.").arg(text), false);
        return std::nullopt;
    }
    return labquery::target(ws_, *a);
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

QString LabTool::idleLabel() const { return question_ == Crack ? tr("Trouver le mot de passe") : tr("Lancer l'expérience"); }

void LabTool::finished()
{
    running_ = false;
    poll_.stop();
    progress_->hide();
    run_->setText(idleLabel());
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
    run_->setEnabled(ready);
    state_->setText(ready              ? tr("Programme arrêté : prêt.")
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
    verdict_->clear();
    detail_->clear();
    detail_->hide();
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
