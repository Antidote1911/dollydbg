#include "labtool.h"

#include "analysis.hpp"
#include "callstack.hpp"
#include "process.hpp"
#include "symbols.hpp"
#include "syscalls.hpp"
#include "theme.h"
#include "workspace.h"

#include <QApplication>
#include <QButtonGroup>
#include <QClipboard>
#include <QComboBox>
#include <QFormLayout>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QSpinBox>
#include <QStackedWidget>
#include <QTableWidget>
#include <QToolButton>
#include <QVBoxLayout>
#include <QtConcurrent>

#include <csignal>

using namespace cm;

namespace {

constexpr int AddressRole = Qt::UserRole + 1;
enum ValueKind { KindText, KindHex, KindNumber };

QString hexa(uint64_t v) { return QStringLiteral("0x") + QString::number(v, 16).toUpper(); }

// Caractère imprimable, sinon son code.
QString byteText(uint8_t b)
{
    const QString code = QString::number(b, 16).toUpper().rightJustified(2, QLatin1Char('0'));
    return b > 32 && b < 127 ? QStringLiteral("%1  %2").arg(code, QChar::fromLatin1(char(b))) : code;
}

QString signalText(int sig)
{
    switch (sig) {
    case SIGSEGV: return QStringLiteral("SIGSEGV");
    case SIGILL: return QStringLiteral("SIGILL");
    case SIGFPE: return QStringLiteral("SIGFPE");
    case SIGABRT: return QStringLiteral("SIGABRT");
#ifndef _WIN32
    case SIGTRAP: return QStringLiteral("SIGTRAP");
    case SIGBUS: return QStringLiteral("SIGBUS");
#endif
    default: return QStringLiteral("signal %1").arg(sig);
    }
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
            "qui change le chemin suivi. Une comparaison faite d'un bloc, ou sur un hachage, ne laisse rien voir.")},
        {"analyze", tr("Quelle fonction transforme ceci en cela ?"),
         tr("Donnez une entrée et le résultat attendu : le Labo essaie toutes les fonctions du module, avec plusieurs ordres d'arguments.")},
    };
    questions_ = new QButtonGroup(this);
    questions_->setExclusive(true);
    auto* grid = new QGridLayout;
    grid->setSpacing(6);
    for (int i = 0; i < 4; ++i) {
        auto* b = new QToolButton;
        b->setObjectName(QStringLiteral("LabQuestion%1").arg(i));
        b->setCheckable(true);
        b->setIcon(theme::icon(QString::fromLatin1(questions[i].icon)));
        b->setText(questions[i].title);
        b->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        b->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        b->setMinimumHeight(34);
        b->setProperty("intro", questions[i].intro);
        questions_->addButton(b, i);
        grid->addWidget(b, i / 2, i % 2);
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
        influenceFrom_->addItem(tr("Partir de l'arrêt actuel, jusqu'au retour de la fonction"));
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
            functionRow_->setVisible(i == 0);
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
    lay->addWidget(forms_);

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
        if (const uint64_t a = table_->item(row, column)->data(AddressRole).toULongLong()) emit ws_.codeRequested(a);
    });
    connect(table_, &QWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        QTableWidgetItem* item = table_->itemAt(pos);
        if (!item) return;
        const uint64_t a = item->data(AddressRole).toULongLong();
        QMenu m(this);
        if (a) {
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
        progress_->setValue(permille_);
        state_->setText(tr("%L1 expériences…").arg(qulonglong(runs_.load())));
    });
    connect(&ws, &Workspace::debugStateChanged, this, &LabTool::refreshState);
    connect(&ws, &Workspace::processChanged, this, [this] {
        refreshModules();
        refreshState();
    });
    connect(&ws, &Workspace::analysisFinished, this, &LabTool::refreshModules);
    connect(&ws, &Workspace::aboutToCloseProcess, this, &LabTool::stop);
    connect(&ws, &Workspace::labRequested, this, [this](uint64_t a) {
        setFunction(a);
        if (questions_->checkedId() == Find) ask(Formula);
    });
    ask(Formula);
    refreshModules();
    refreshState();
}

LabTool::~LabTool() { stop(); }

void LabTool::stop()
{
    cancel_ = true;
    watcher_.waitForFinished();
}

void LabTool::ask(Question question)
{
    if (running_) { // la question en cours garde la main
        if (auto* b = questions_->button(forms_->currentIndex())) b->setChecked(true);
        return;
    }
    questions_->button(question)->setChecked(true);
    intro_->setText(questions_->button(question)->property("intro").toString());
    if (forms_->currentIndex() != question) clearAnswer();
    forms_->setCurrentIndex(question);
    // La pile prend la hauteur du formulaire montré, pas du plus grand.
    for (int i = 0; i < forms_->count(); ++i)
        forms_->widget(i)->setSizePolicy(QSizePolicy::Preferred, i == question ? QSizePolicy::Preferred : QSizePolicy::Ignored);
    forms_->adjustSize();
    functionRow_->setVisible(question != Find && !(question == Influence && influenceFrom_->currentIndex() == 1));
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
    function_->setText(text);
}

LabAbi LabTool::abiAt(uint64_t address) const
{
    // Programme Windows sous Wine : image PE, convention d'appel de Microsoft.
    uint8_t mz[2] = {};
    const auto mod = ws_.process().moduleAt(address);
    return mod && ws_.process().read(mod->base, mz, 2) && mz[0] == 'M' && mz[1] == 'Z' ? LabAbi::Windows : LabAbi::SystemV;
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
    Target t{*a, 0, abiAt(*a), text};
    if (auto an = ws_.analysis(*a)) {
        if (const AnalyzedFunction* f = an->functionAt(*a); f && f->size) {
            t.start = f->start;
            t.end = f->start + f->size;
        }
    } else if (auto* sym = ws_.symbols()) {
        if (auto hit = sym->lookup(*a); hit && hit->size) {
            t.start = hit->start;
            t.end = hit->start + hit->size;
        }
    }
    if (!t.end) t.end = t.start + 0x400;
    return t;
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
    switch (forms_->currentIndex()) {
    case Formula: job = formulaJob(); break;
    case Influence: job = influenceJob(); break;
    case Climb: job = climbJob(); break;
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
    watcher_.setFuture(QtConcurrent::run([this, dbg, job = std::move(job)]() -> Result {
        std::string error;
        auto lab = Lab::create(*dbg, &error);
        if (!lab) return {{}, QString::fromStdString(error)};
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

void LabTool::finished()
{
    running_ = false;
    poll_.stop();
    progress_->hide();
    run_->setText(tr("Lancer l'expérience"));
    const Result r = watcher_.result();
    const qint64 ms = clock_.elapsed();
    if (!r.error.isEmpty()) answer(tr("Le Labo n'a pas pu démarrer"), r.error, false);
    else if (cancel_) answer(tr("Expérience arrêtée"), {}, false);
    else if (r.show) {
        r.show();
        ws_.log(tr("Labo : %1").arg(verdict_->text()));
    }
    refreshState();
    if (r.show && !cancel_ && run_->isEnabled())
        state_->setText(tr("%L1 expériences en %L2 s. Le programme n'a pas bougé.").arg(qulonglong(runs_.load())).arg(double(ms) / 1000, 0, 'f', 1));
}

void LabTool::refreshState()
{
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

QString LabTool::place(uint64_t address) const
{
    if (!address || !ws_.isOpen()) return QStringLiteral("—");
    if (auto* sym = ws_.symbols())
        if (auto hit = sym->lookup(address))
            return hit->offset ? QStringLiteral("%1+%2").arg(QString::fromStdString(hit->shortName), hexa(hit->offset)) : QString::fromStdString(hit->shortName);
    return QString::fromStdString(ws_.process().describeAddress(address));
}

QString LabTool::describe(const LabOutcome& o) const
{
    switch (o.end) {
    case LabEnd::Returned: return tr("renvoie %1").arg(hexa(o.result));
    case LabEnd::Crashed: return tr("plante (%1, adresse %2)").arg(signalText(o.signal), hexa(o.fault));
    case LabEnd::Blocked: return tr("est arrêtée avant l'appel système %1, qui agirait hors du Labo").arg(QString::fromStdString(syscallName(o.syscall)));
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

LabTool::Job LabTool::influenceJob()
{
    const bool here = influenceFrom_->currentIndex() == 1;
    LabValue input;
    Target t;
    uint64_t address = 0, until = 0;
    size_t size = 0;
    const int order = influenceOrder_->currentIndex();
    if (here) {
        const auto a = ws_.resolve(influenceAddress_->text().trimmed());
        uint8_t probe = 0;
        // Registres acceptés : l'arrêt en cours donne leur valeur.
        const auto regs = ws_.stopped() ? ws_.debugger()->registers(ws_.debugger()->currentThread()) : std::nullopt;
        std::optional<uint64_t> at = a;
        static const char* const names[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
        for (uint8_t i = 0; regs && i < 16; ++i)
            if (influenceAddress_->text().trimmed().compare(QLatin1String(names[i]), Qt::CaseInsensitive) == 0) at = registerValue(*regs, i);
        if (!at || !ws_.process().read(*at, &probe, 1)) {
            answer(tr("Adresse illisible"), tr("« %1 » : donnez l'adresse des octets à étudier, ou le registre qui la contient.").arg(influenceAddress_->text()), false);
            return {};
        }
        address = *at;
        size = size_t(influenceSize_->value());
        if (regs)
            if (const auto frames = callStack(ws_.process(), ws_.symbols(), *regs); frames.size() > 1) until = frames[1].address;
        if (!until) {
            answer(tr("Retour de la fonction introuvable"), tr("La pile d'appels ne donne pas l'adresse où la fonction revient."), false);
            return {};
        }
    } else {
        const auto f = target();
        if (!f) return {};
        t = *f;
        const auto v = value(influenceKind_, influenceValue_);
        if (!v) return {};
        input = *v;
        if (input.bytes.size() > 1024) {
            answer(tr("Entrée trop longue"), tr("1 024 octets au plus."), false);
            return {};
        }
        size = input.bytes.size();
    }
    return [=, this](Lab& lab, const LabProgress& progress) -> Answer {
        LabRun run;
        uint64_t at = address;
        if (here) run.until = until;
        else {
            at = lab.input();
            run.writes.push_back({at, input.bytes});
            run.call = LabCall{t.start, {}, t.abi};
            if (order == 2) run.call->args = {lab.output(), at, size};
            else run.call->args = {at, size, lab.output()};
            if (order) run.read = {{lab.output(), std::max<size_t>(64, size * 2)}};
        }
        const auto map = labInfluence(lab, run, at, size, progress);
        return [this, map] {
            if (!map) {
                answer(tr("Expérience impossible"), tr("L'exécution de référence n'a pas pu être suivie."), false);
                return;
            }
            static const char* const names[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
            size_t active = 0, inert = 0;
            setColumns({tr("Octet"), tr("Valeur"), tr("Lu par"), tr("Premier effet"), tr("Ce qui change"), tr("Saut basculé"), tr("Résultat")});
            for (const LabInfluence& b : map->bytes) {
                QString change = QStringLiteral("—");
                if (b.effectRegister == 16) change = tr("drapeaux");
                else if (b.effectRegister >= 0)
                    change = QStringLiteral("%1 : %2 → %3").arg(QLatin1String(names[b.effectRegister]), hexa(b.effectBefore), hexa(b.effectAfter));
                active += b.changesResult;
                const bool none = !b.effectAt && !b.changesResult;
                inert += none;
                addRow({QString::number(b.index), byteText(b.value), place(b.readAt), place(b.effectAt), change, place(b.branchAt),
                        b.changesResult ? (b.outcome.end == LabEnd::Returned && b.outcome.result == map->base.result ? tr("sortie différente") : describe(b.outcome))
                                        : tr("inchangé")},
                       {0, 0, b.readAt, b.effectAt, b.effectAt, b.branchAt, 0}, b.changesResult ? theme::Accent : none ? theme::surfaces().TextFaint : QColor());
            }
            table_->resizeColumnsToContents();
            answer(tr("Octets qui changent le résultat : %1 sur %2").arg(qulonglong(active)).arg(qulonglong(map->bytes.size())),
                   tr("Sans changement, la fonction %1 (%L2 instructions). Octets sans aucun effet avec les valeurs essayées : %3.")
                       .arg(describe(map->base))
                       .arg(qulonglong(map->base.steps)).arg(qulonglong(inert)),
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
    return [this, t = *t, alphabet, length](Lab& lab, const LabProgress& progress) -> Answer {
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
        return [this, climb, show] {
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
    std::vector<uint64_t> functions;
    for (const auto& f : an->functions)
        if (f.name.size() < 4 || f.name.compare(f.name.size() - 4, 4, "@plt") != 0) functions.push_back(f.start);
    const LabAbi abi = abiAt(an->module.base);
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
            setColumns({tr("Adresse"), tr("Fonction"), tr("Appel"), tr("Où est le résultat")});
            for (const LabMatch& m : found) {
                QStringList args;
                for (const auto& [kind, v] : m.args)
                    args << (kind == LabArg::Input ? (number ? tr("nombre") : tr("entrée")) : kind == LabArg::Length ? tr("longueur") : kind == LabArg::Output ? tr("sortie") : hexa(v));
                const QString where = m.where == LabMatch::Where::Result          ? tr("valeur renvoyée")
                                      : m.where == LabMatch::Where::ResultSwapped ? tr("valeur renvoyée, octets inversés")
                                      : m.where == LabMatch::Where::Output        ? tr("tampon de sortie")
                                      : m.where == LabMatch::Where::InPlace       ? tr("entrée, modifiée sur place")
                                                                                  : tr("mémoire désignée par la valeur renvoyée");
                addRow({hexa(m.function), place(m.function), QStringLiteral("f(%1)").arg(args.join(QStringLiteral(", "))), where},
                       {m.function, m.function, m.function, m.function});
            }
            table_->resizeColumnsToContents();
            const QString hint = single && found.size() > 1 ? tr("Ajoutez un deuxième exemple pour écarter les coïncidences.") : QString();
            answer(found.size() == 1 ? place(found[0].function) : tr("%1 fonctions conviennent").arg(qulonglong(found.size())),
                   hint.isEmpty() ? tr("%L1 fonctions essayées.").arg(qulonglong(total)) : hint, true);
        };
    };
}

QWidget* createLabTool(Workspace& ws) { return new LabTool(ws); }
