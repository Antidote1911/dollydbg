#include "assistanttool.h"

#include "assistant.h"
#include "assistantsettings.h"
#include "corereport.h"
#include "hextools.h"
#include "localmodels.h"
#include "localmodelsdialog.h"
#include "luaengine.h"
#include <QFileDialog>
#include <QDir>
#include <QFileInfo>
#include "theme.h"
#include "workspace.h"

#include <QClipboard>
#include <QCheckBox>
#include <QComboBox>
#include <QCompleter>
#include <QLineEdit>
#include <QSpinBox>
#include <QPainter>
#include <QStandardItemModel>
#include <QStyledItemDelegate>
#include <QAbstractItemView>
#include <QStringListModel>
#include <QGuiApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QKeyEvent>
#include <QLabel>
#include <QLocale>
#include <QJsonDocument>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollBar>
#include <QSplitter>
#include <QTextBlock>
#include <QTextBrowser>
#include <QTime>
#include <QToolButton>
#include <QVBoxLayout>

namespace {
// Propriété de bloc d'une réflexion dépliée dans la conversation (valeur : rang + 1).
constexpr int kThoughtProperty = QTextFormat::UserProperty + 7;
const QRegularExpression instructionLine(QStringLiteral("^([0-9A-F]{1,16})  (?=\\s*\\S)"), QRegularExpression::MultilineOption);

QTextCharFormat linkFormat(const QString& target)
{
    QTextCharFormat format;
    format.setAnchor(true);
    format.setAnchorHref(target);
    format.setForeground(theme::Accent);
    format.setFontUnderline(true);
    return format;
}

QString cpuLink(int session, quint64 address)
{
    return QStringLiteral("cpu:%1/%2").arg(session).arg(address, 0, 16);
}
} // namespace

namespace {

constexpr int kPriceRole = Qt::UserRole + 1;

// Prix d'un modèle tel que la liste l'affiche : « gratuit », ou dollars par million de jetons, entrée / sortie.
QString priceText(const QString& model)
{
    if (Assistant::isFree(model)) return AssistantTool::tr("gratuit");
    const auto p = Assistant::price(model);
    if (!p) return {};
    auto dollars = [](double v) { return QStringLiteral("$") + QString::number(v, 'g', 3); };
    return dollars(p->first) + QStringLiteral(" / ") + dollars(p->second);
}

// Ligne de la liste des modèles : le nom, et son prix aligné à droite, plus discret.
class PriceDelegate : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        QStyledItemDelegate::paint(painter, option, index);
        const QString price = index.data(kPriceRole).toString();
        if (price.isEmpty()) return;
        painter->save();
        QColor color = option.palette.color(option.state & QStyle::State_Selected ? QPalette::HighlightedText : QPalette::Text);
        color.setAlphaF(0.6);
        painter->setPen(color);
        painter->drawText(option.rect.adjusted(0, 0, -6, 0), Qt::AlignRight | Qt::AlignVCenter, price);
        painter->restore();
    }
    QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        QSize size = QStyledItemDelegate::sizeHint(option, index);
        if (const QString price = index.data(kPriceRole).toString(); !price.isEmpty())
            size.rwidth() += option.fontMetrics.horizontalAdvance(price) + 24;
        return size;
    }
};

} // namespace

AssistantTool::AssistantTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws), assistant_(new Assistant(ws, this))
{
    setObjectName("AssistantTool");
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(4, 4, 4, 4);
    auto* bar = new QHBoxLayout;
    models_ = new QComboBox;
    models_->setAccessibleName(tr("Modèle"));
    models_->setToolTip(tr("Modèle proposé par le serveur (avec Ollama : ollama pull <nom> pour en ajouter)"));
    models_->setMinimumContentsLength(18);
    // Champ modifiable pour chercher : un fragment (« sonnet », « glm-5 ») propose les modèles qui le contiennent.
    models_->setEditable(true);
    models_->setInsertPolicy(QComboBox::NoInsert);
    models_->setMaxVisibleItems(20);
    models_->lineEdit()->setPlaceholderText(tr("Rechercher un modèle…"));
    models_->setItemDelegate(new PriceDelegate(models_));
    // Classement de la liste, quand le service donne ses prix (OpenRouter).
    order_ = new QComboBox;
    order_->setAccessibleName(tr("Classement des modèles"));
    order_->setToolTip(tr("Classement des modèles. Prix annoncés par le service, en dollars par million de jetons : entrée / sortie"));
    order_->addItems({tr("Par fournisseur"), tr("Gratuits seulement"), tr("Moins chers d'abord"), tr("Plus chers d'abord")});
    order_->setCurrentIndex(std::clamp(assistantSettings::value("modelOrder").toInt(), 0, 3));
    order_->setVisible(false);
    connect(order_, &QComboBox::activated, this, [this](int index) {
        assistantSettings::setValue("modelOrder", index);
        fillModels(listed_);
        if (const int at = models_->findData(Assistant::model()); at >= 0) {
            models_->blockSignals(true);
            models_->setCurrentIndex(at);
            models_->blockSignals(false);
        } else {
            models_->setEditText(Assistant::model());
        }
    });
    auto* finder = new QCompleter(new QStringListModel(models_), models_);
    finder->setCaseSensitivity(Qt::CaseInsensitive);
    finder->setFilterMode(Qt::MatchContains);
    finder->setCompletionMode(QCompleter::PopupCompletion);
    finder->setMaxVisibleItems(15);
    models_->lineEdit()->setCompleter(finder);
    connect(finder, qOverload<const QString&>(&QCompleter::activated), this, [this](const QString& name) {
        for (int i = 0; i < models_->count(); ++i)
            if (models_->itemData(i).toString() == name) return chooseModel(i);
    });
    // Texte qui ne désigne aucun modèle : le champ reprend le modèle choisi.
    connect(models_->lineEdit(), &QLineEdit::editingFinished, this, [this] {
        if (models_->findData(models_->currentText()) < 0 && models_->currentIndex() >= 0)
            models_->setEditText(models_->itemData(models_->currentIndex()).toString());
    });
    // Taille du contexte : plus grande, le modèle garde plus de résultats d'outils, mais il lui faut plus de mémoire.
    auto* context = new QComboBox;
    context->setAccessibleName(tr("Taille du contexte"));
    context->setToolTip(tr("Taille du contexte du modèle, en jetons : plus grande, l'assistant garde plus de résultats d'outils, "
                           "mais le modèle demande plus de mémoire à la carte graphique. Avec llama.cpp, ne pas dépasser le contexte du serveur (--ctx-size). "
                           "Les modèles installés par DollyDbg ont toujours au moins 32 k"));
    for (int k : {8, 16, 32, 64}) context->addItem(tr("%1 k").arg(k), k * 1024);
    if (context->findData(Assistant::contextTokens()) < 0)
        context->addItem(tr("%1 k").arg(Assistant::contextTokens() / 1024), Assistant::contextTokens());
    context->setCurrentIndex(context->findData(Assistant::contextTokens()));
    connect(context, &QComboBox::currentIndexChanged, this, [context] { Assistant::setContextTokens(context->currentData().toInt()); });
    auto* refreshBtn = theme::iconButton("refresh", tr("Relire la liste des modèles"));
    auto* serverBtn = new QToolButton;
    serverBtn->setText(tr("Serveur…"));
    serverBtn->setObjectName("AssistantServer");
    serverBtn->setToolTip(tr("Adresse du serveur de modèles (Ollama, llama.cpp ou service en ligne) et sa clé d'API"));
    auto* localBtn = new QToolButton;
    localBtn->setText(tr("Modèles gratuits…"));
    localBtn->setObjectName("AssistantLocalModels");
    localBtn->setToolTip(assistantSettings::usingSudoProfile()
                             ? tr("Lancez DollyDbg sans sudo pour installer ou supprimer un modèle.")
                             : tr("Installer sur cet ordinateur un modèle gratuit (Qwen4…), lancé par DollyDbg : rien d'autre à installer"));
    connect(localBtn, &QToolButton::clicked, this, &AssistantTool::showLocalModels);
    auto* explainBtn = new QToolButton;
    explainBtn->setText(tr("Expliquer la fonction"));
    explainBtn->setToolTip(tr("Demande ce que fait la fonction affichée dans le CPU"));
    whyBtn_ = new QToolButton;
    whyBtn_->setObjectName("ExplainStop");
    whyBtn_->setText(tr("Pourquoi cet arrêt ?"));
    whyBtn_->setToolTip(tr("Demande d'expliquer l'arrêt courant du programme (plantage, signal, point d'arrêt)"));
    auto* newBtn = new QToolButton;
    newBtn->setText(tr("Effacer"));
    newBtn->setToolTip(tr("Nouvelle conversation"));
    status_ = new QLabel;
    status_->setObjectName("Dim");
    // Deux rangées : le panneau reste utilisable dans une colonne étroite.
    bar->addWidget(models_, 1);
    bar->addWidget(order_);
    bar->addWidget(refreshBtn);
    bar->addWidget(serverBtn);
    bar->addWidget(localBtn);
    coreBtn_ = new QToolButton;
    coreBtn_->setText(tr("Ouvrir un core…"));
    coreBtn_->setToolTip(tr("Examiner un fichier core Linux avec GDB"));
    coreBtn_->setVisible(!CoreReport::executable().isEmpty());
    bar->addWidget(coreBtn_);
    // Copie de toute la conversation : questions, réponses, et le contenu de chaque résultat d'outil (replié en lien
    // dans le panneau).
    auto* copyBtn = theme::iconButton("copy", tr("Copier toute la conversation"));
    copyBtn->setObjectName("AssistantCopy");
    connect(copyBtn, &QToolButton::clicked, this, [this] {
        QGuiApplication::clipboard()->setText(conversationText());
        status_->setText(tr("conversation copiée"));
    });
    bar->addWidget(copyBtn);
    bar->addWidget(newBtn);
    lay->addLayout(bar);
    auto* quick = new QHBoxLayout;
    quick->addWidget(explainBtn);
    quick->addWidget(whyBtn_);
    auto* autoStop = new QToolButton;
    autoStop->setObjectName("AutoStopReport");
    autoStop->setText(tr("Relevé automatique"));
    autoStop->setCheckable(true);
    autoStop->setToolTip(tr("Afficher l’instruction et le motif de l’arrêt courant, y compris après un pas à pas."));
    quick->addWidget(autoStop);
    // Journal d'observation : la séance est recopiée au fil de l'eau dans un fichier fixe, pour la suivre de l'extérieur.
    auto* observe = new QToolButton;
    observe->setObjectName("AssistantObservationLog");
    observe->setText(tr("Journal d'observation"));
    observe->setCheckable(true);
    if (qEnvironmentVariableIsSet("DOLLYDBG_AI_LOG")) {
        observe->setChecked(true);
        observe->setEnabled(false);
        observe->setToolTip(tr("Journal imposé par DOLLYDBG_AI_LOG : %1").arg(assistant_->logFile()));
    } else {
        observe->setChecked(Assistant::observationLog());
        observe->setToolTip(tr("Recopier la séance (questions, réflexion, outils et leurs résultats, réponses) au fil de l'eau dans %1. "
                               "Ce fichier contient ce que lit l'assistant : laissez-le éteint pour un programme confidentiel.")
                                .arg(QDir::toNativeSeparators(Assistant::observationLogPath())));
        connect(observe, &QToolButton::toggled, this, [this](bool on) {
            Assistant::setObservationLog(on);
            assistant_->setLogFile(on ? Assistant::observationLogPath() : QString());
            status_->setText(on ? tr("journal d'observation ouvert") : tr("journal d'observation fermé"));
        });
    }
    quick->addWidget(observe);
    auto* folderBtn = new QToolButton;
    folderBtn->setObjectName("AssistantFolder");
    folderBtn->setText(tr("Dossier…"));
    folderBtn->setToolTip(tr("Choisir un dossier dont l'assistant peut lire les fichiers, et en écrire avec votre accord"));
    connect(folderBtn, &QToolButton::clicked, this, &AssistantTool::chooseFolder);
    quick->insertWidget(2, folderBtn);
    quick->addStretch();
    quick->addWidget(status_);
    // Coût de la conversation (OpenRouter le donne ; sinon les jetons consommés).
    auto* cost = new QLabel;
    cost->setObjectName("Dim");
    cost->setAccessibleName(tr("Coût de la conversation"));
    cost->setProperty("assistantCost", true);
    quick->addWidget(cost);
    connect(assistant_, &Assistant::usageReported, cost, [cost](double dollars, qint64 tokens) {
        if (dollars > 0) cost->setText(tr("conversation : %1 $").arg(QLocale().toString(dollars, 'f', dollars < 0.1 ? 4 : 2)));
        else if (tokens > 0) cost->setText(tr("conversation : %1 jetons").arg(QLocale().toString(tokens)));
        else cost->clear();
    });
    lay->addLayout(quick);
    // Dossier de travail ouvert : son chemin, l'autorisation d'écrire, l'annulation.
    folderRow_ = new QWidget;
    folderRow_->setObjectName("AssistantFolderRow");
    auto* folderLay = new QHBoxLayout(folderRow_); // une seule rangée : le panneau est souvent bas
    folderLay->setContentsMargins(0, 0, 0, 0);
    folderPath_ = new QLabel;
    folderPath_->setTextFormat(Qt::PlainText);
    folderPath_->setAccessibleName(tr("Dossier de travail"));
    folderPath_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    folderWrites_ = new QCheckBox(tr("Autoriser les écritures (session)"));
    folderWrites_->setObjectName("AssistantFolderWrites");
    folderWrites_->setToolTip(tr("Autoriser les écritures dans ce dossier pour cette session : l'assistant y crée et modifie des fichiers "
                                 "sans demander à chaque fois. La case se décoche quand le dossier change ou se ferme."));
    connect(folderWrites_, &QCheckBox::toggled, this, [this](bool on) { assistant_->setFolderWritesAllowed(on); });
    folderUndo_ = new QToolButton;
    folderUndo_->setObjectName("AssistantFolderUndo");
    folderUndo_->setText(tr("Annuler"));
    folderUndo_->setToolTip(tr("Rétablir le fichier d'avant la dernière écriture de l'assistant"));
    connect(folderUndo_, &QToolButton::clicked, this, &AssistantTool::undoFileChange);
    auto* folderClose = new QToolButton;
    folderClose->setObjectName("AssistantFolderClose");
    folderClose->setText(tr("Fermer"));
    folderClose->setToolTip(tr("Fermer le dossier"));
    connect(folderClose, &QToolButton::clicked, this, [this] {
        if (!assistant_->busy()) assistant_->closeFolder();
    });
    folderLay->addWidget(folderPath_, 1);
    folderLay->addWidget(folderWrites_);
    folderLay->addWidget(folderUndo_);
    folderLay->addWidget(folderClose);
    folderRow_->hide();
    lay->addWidget(folderRow_);
    connect(assistant_, &Assistant::folderChanged, this, &AssistantTool::refreshFolder);
    auto* stopReport = new QLabel;
    stopReport->setObjectName("LastStopReport");
    stopReport->setAccessibleName(tr("Dernier arrêt observé"));
    stopReport->setTextFormat(Qt::PlainText);
    stopReport->setTextInteractionFlags(Qt::TextSelectableByMouse);
    stopReport->setWordWrap(true);
    stopReport->hide();
    lay->addWidget(stopReport);
    auto* elfNotice = new QLabel(tr("Cette explication porte sur une capture antérieure. Pour lire les octets actuels, sélectionnez de nouveau l’instruction dans l’explorateur ELF."));
    elfNotice->setObjectName("ElfCaptureNotice");
    elfNotice->setWordWrap(true);
    elfNotice->hide();
    lay->addWidget(elfNotice);
    connect(assistant_, &Assistant::elfSourceChanged, elfNotice, &QLabel::show);
    connect(assistant_, &Assistant::inspectionChanged, this, [this, elfNotice] {
        QObject::disconnect(elfEdit_);
        QObject::disconnect(elfClose_);
        elfNotice->hide();
    });
    auto refreshReport = [this, autoStop, stopReport] {
        if (autoStop->isChecked() && !assistant_->offline() && ws_.stopped()) {
            if (const auto stop = ws_.debugger()->lastStop()) {
                stopReport->setText(assistant_->stopSummary(*stop));
                stopReport->show();
                return;
            }
        }
        stopReport->hide();
    };
    connect(autoStop, &QToolButton::toggled, this, refreshReport);
    connect(&ws_, &Workspace::debugStateChanged, this, refreshReport);
    connect(&ws_, &Workspace::processChanged, stopReport, &QLabel::hide);
    connect(&ws_, &Workspace::patchesChanged, this, refreshReport);
    connect(assistant_, &Assistant::inspectionChanged, this, [this, autoStop, refreshReport] {
        autoStop->setEnabled(!assistant_->offline());
        refreshReport();
    });
    setMinimumWidth(340);

    auto* split = new QSplitter(Qt::Vertical);
    output_ = new QTextBrowser;
    output_->setObjectName("AssistantConversation");
    output_->setOpenLinks(false);
    detail_ = new QTextBrowser;
    detail_->setObjectName("AssistantToolResult");
    detail_->setAccessibleName(tr("Résultat de l'outil"));
    detail_->setOpenLinks(false);
    detail_->setFont(theme::monospaceFont());
    detail_->hide();
    connect(output_, &QTextBrowser::anchorClicked, this, &AssistantTool::activateLink);
    connect(detail_, &QTextBrowser::anchorClicked, this, &AssistantTool::activateLink);
    auto resetSession = [this] {
        ++session_;
        showSessionLabel_ = true;
        instructions_.clear();
        visibleResult_ = -1;
        detail_->hide();
    };
    connect(&ws_, &Workspace::processChanged, this, [this, resetSession] {
        if (!assistant_->offline()) resetSession();
    });
    connect(assistant_, &Assistant::inspectionChanged, this, [this, explainBtn, resetSession] {
        resetSession();
        const bool offline = assistant_->offline();
        const auto& instruction = assistant_->elfInstruction();
        coreBtn_->setVisible(offline || !CoreReport::executable().isEmpty());
        if (!instruction.isEmpty()) {
            coreBtn_->setText(tr("Fermer la sélection ELF"));
            coreBtn_->setToolTip(instruction.value("file").toString());
        } else {
            coreBtn_->setText(offline ? tr("Fermer le core") : tr("Ouvrir un core…"));
            coreBtn_->setToolTip(offline ? assistant_->coreFile() : tr("Examiner un fichier core Linux avec GDB"));
        }
        explainBtn->setEnabled(!offline);
        whyBtn_->setEnabled(!offline && ws_.stopped() && !assistant_->busy());
    });
    connect(coreBtn_, &QToolButton::clicked, this, [this] {
        if (assistant_->busy()) return;
        if (assistant_->offline()) {
            assistant_->clear();
            return;
        }
        const QString path = QFileDialog::getOpenFileName(this, tr("Ouvrir un fichier core ELF"));
        if (path.isEmpty()) return;
        const QString error = assistant_->selectCore(path);
        if (!error.isEmpty()) append(error, theme::Bad);
        else send(tr("Quel signal est enregistré dans ce core, quel thread GDB a-t-il sélectionné et combien de threads y figurent ?"));
    });
    auto* hexHub = HexHub::of(ws_);
    connect(hexHub, &HexHub::explainElfRequested, this, [this, hexHub](const QJsonObject& instruction, HexDocument* doc) {
        const QString error = assistant_->selectElfInstruction(instruction);
        if (!error.isEmpty()) { append(error, theme::Bad); return; }
        elfEdit_ = connect(doc, &HexDocument::changed, this, [this, doc, revision = doc->history().contentRevision(), path = doc->path()] {
            if (revision != doc->history().contentRevision() || path != doc->path()) assistant_->markElfSourceChanged();
        });
        elfClose_ = connect(hexHub, &HexHub::documentClosing, this, [this, doc](HexDocument* closing) {
            if (doc == closing) assistant_->markElfSourceChanged();
        });
        send(tr("Que fait cette instruction ?"));
    });
    output_->setAccessibleName(tr("Conversation avec l'assistant"));
    output_->setReadOnly(true);
    output_->setFont(theme::monospaceFont());
    auto* bottom = new QWidget;
    auto* row = new QHBoxLayout(bottom);
    row->setContentsMargins(0, 0, 0, 0);
    input_ = new QPlainTextEdit;
    input_->setAccessibleName(tr("Question à l'assistant"));
    input_->setPlaceholderText(tr("Question — Entrée : envoyer, Maj+Entrée : nouvelle ligne"));
    input_->installEventFilter(this);
    sendBtn_ = new QToolButton;
    sendBtn_->setText(tr("Envoyer"));
    stopBtn_ = new QToolButton;
    stopBtn_->setText(tr("Arrêter"));
    stopBtn_->setEnabled(false);
    auto* buttons = new QVBoxLayout;
    buttons->addWidget(sendBtn_);
    buttons->addWidget(stopBtn_);
    buttons->addStretch();
    buttons->addWidget(context);
    row->addWidget(input_, 1);
    row->addLayout(buttons);
    split->addWidget(output_);
    split->addWidget(detail_);
    split->addWidget(bottom);
    split->setStretchFactor(0, 4);
    split->setStretchFactor(1, 1);
    lay->addWidget(split, 1);

    // Où part ce que lit l'assistant : dit au départ, et redit à chaque changement de serveur.
    const QString reads = tr("Il lit le programme (désassemblage, chaînes, mémoire, état du débogueur) sans le modifier ; il ne le fait avancer "
                             "(pas à pas, trace) qu'avec votre accord. Ses réponses peuvent être fausses : vérifiez les adresses qu'il cite.");
    append((Assistant::onlineServer() ? onlineNotice() : tr("Assistant local : le modèle tourne sur cette machine (serveur Ollama ou llama.cpp, ou modèle gratuit installé par DollyDbg), "
                                                                "rien n'est envoyé ailleurs.")) + QLatin1Char(' ') + reads,
           theme::surfaces().TextDim);
    if (assistantSettings::usingSudoProfile())
        append(tr("Avec sudo, les réglages de votre assistant sont repris pour cette séance. Les changements ne seront pas enregistrés."),
               theme::surfaces().TextDim);

    connect(assistant_, &Assistant::modelsListed, this, [this](const QStringList& names) {
        fillModels(names);
        if (names.isEmpty()) {
            status_->setText(tr("aucun modèle installé"));
            if (!LocalModels::selected()) append(tr("Le serveur répond mais n'a aucun modèle."), theme::Bad);
            if (assistantSettings::usingSudoProfile())
                append(tr("Lancez DollyDbg sans sudo pour installer ou supprimer un modèle."), theme::surfaces().TextDim);
            else
                append(tr("Installer un modèle gratuit sur cet ordinateur…"), theme::Accent, true, QStringLiteral("install:models"));
            return;
        }
        // Sans choix enregistré : un modèle spécialisé dans le code s'il y en a un, sinon le premier.
        int at = models_->findData(Assistant::model());
        for (int i = 0; at < 0 && i < models_->count(); ++i)
            if (models_->itemData(i).toString().contains(QLatin1String("coder"), Qt::CaseInsensitive)) at = i;
        for (int i = 0; at < 0 && i < models_->count(); ++i)
            if (!models_->itemData(i).toString().isEmpty()) at = i;
        models_->blockSignals(true);
        models_->setCurrentIndex(at);
        models_->blockSignals(false);
        if (at >= 0) Assistant::setModel(models_->itemData(at).toString());
        status_->setText(QString());
    });
    connect(models_, qOverload<int>(&QComboBox::activated), this, &AssistantTool::chooseModel);
    connect(refreshBtn, &QToolButton::clicked, assistant_, &Assistant::listModels);
    connect(serverBtn, &QToolButton::clicked, this, &AssistantTool::editServer);
    connect(newBtn, &QToolButton::clicked, this, [this] {
        assistant_->clear();
        output_->clear();
        showSessionLabel_ = true;
        results_.clear();
        openThoughts_.clear();
        instructions_.clear();
        visibleResult_ = -1;
        detail_->clear();
        detail_->hide();
        setBusy(false);
    });
    connect(sendBtn_, &QToolButton::clicked, this, [this] { send(input_->toPlainText()); });
    connect(stopBtn_, &QToolButton::clicked, this, [this] {
        assistant_->stop();
        append(tr("(arrêté)"), theme::surfaces().TextDim);
        setBusy(false);
    });
    connect(explainBtn, &QToolButton::clicked, this, [this] {
        const uint64_t at = ws_.codeCursor() ? ws_.codeCursor() : ws_.defaultCodeAddress();
        send(tr("Explique ce que fait la fonction qui contient l'adresse %1 : son rôle, ses arguments, ce qu'elle renvoie.").arg(at, 0, 16));
    });
    connect(whyBtn_, &QToolButton::clicked, this, [this] { send(tr("Pourquoi le programme est-il arrêté ici ?"), true); });
    connect(&ws_, &Workspace::debugStateChanged, this, [this] { whyBtn_->setEnabled(sendBtn_->isEnabled() && !assistant_->offline() && ws_.stopped()); });
    whyBtn_->setEnabled(ws_.stopped());

    // Réflexion du modèle : gardée comme un résultat d'outil (lien replié), lisible pendant qu'elle s'écrit, et copiée
    // avec la conversation.
    connect(assistant_, &Assistant::thinking, this, [this](const QString& part) {
        if (thinkingResult_ < 0) {
            answering_ = false;
            thinkingResult_ = int(results_.size());
            results_.append({QString(), false, session_});
            append(thoughtLabel(thinkingResult_), theme::surfaces().TextDim, true, QStringLiteral("think:%1").arg(thinkingResult_));
        }
        results_[thinkingResult_].text += part;
        if (openThoughts_.contains(thinkingResult_)) { // dépliée pendant qu'elle s'écrit : le texte s'y ajoute
            const QTextBlock block = thoughtBlock(thinkingResult_);
            if (block.isValid()) {
                auto* bar = output_->verticalScrollBar();
                const bool atEnd = bar->value() >= bar->maximum() - 4;
                QTextCursor c(block);
                c.movePosition(QTextCursor::EndOfBlock);
                QTextCharFormat f;
                f.setForeground(theme::surfaces().TextDim);
                c.insertText(QString(part).replace(QLatin1Char('\n'), QChar::LineSeparator), f);
                if (block.position() < answerStart_) answerStart_ += int(part.size());
                if (atEnd) bar->setValue(bar->maximum());
            }
        }
        const auto words = results_[thinkingResult_].text.count(QLatin1Char(' '));
        status_->setText(tr("réflexion… (%n mot(s))", nullptr, int(words)));
    });
    connect(assistant_, &Assistant::textAdded, this, [this](const QString& chunk) {
        endThinking();
        status_->setText(tr("réponse…"));
        if (!answering_) answerStart_ = output_->document()->characterCount() - 1;
        append(chunk, theme::surfaces().Text, !answering_);
        answering_ = true;
    });
    connect(assistant_, &Assistant::toolCalled, this, [this](const QString& name, const QString& args, const QString& result) {
        endThinking();
        answering_ = false;
        const bool disassembly = name == QLatin1String("disassemble") || name == QLatin1String("decompile");
        if (disassembly) {
            auto it = instructionLine.globalMatch(result);
            while (it.hasNext()) instructions_.insert(it.next().captured(1).toULongLong(nullptr, 16));
        }
        QString display = result;
        if (name == QLatin1String("ghidra_program") || name == QLatin1String("elf_instruction")) {
            const auto report = QJsonDocument::fromJson(result.toUtf8());
            if (report.isObject()) display = QString::fromUtf8(report.toJson(QJsonDocument::Indented)).trimmed();
        }
        QString shownArgs = args == QLatin1String("{}") ? QString() : args;
        if (WorkFolder::isWrite(name)) { // le contenu écrit est dans le résultat, en différences
            shownArgs = QJsonDocument::fromJson(args.toUtf8()).object().value("path").toString();
            if (!assistant_->fileDiff().isEmpty()) display += QStringLiteral("\n\n") + assistant_->fileDiff();
        }
        QString label = QStringLiteral("→ %1 %2  (%3)").arg(name, shownArgs,
                                                           tr("%n ligne(s)", nullptr, int(display.count('\n')) + 1));
        if (!assistant_->offline() && ws_.stopped())
            label += tr(" — %1, thread sélectionné %2").arg(QTime::currentTime().toString("HH:mm:ss.zzz")).arg(ws_.debugger()->currentThread());
        append(label, theme::Accent, true, QStringLiteral("result:%1").arg(results_.size()));
        results_.append({display, disassembly, session_});
        if ((name == QLatin1String("source_location") || name == QLatin1String("ghidra_signature") || name == QLatin1String("gdb_core_summary") ||
             name == QLatin1String("ghidra_program")) && !result.startsWith(QLatin1String("error:")))
            activateLink(QUrl(QStringLiteral("result:%1").arg(results_.size() - 1)));
        status_->setText(tr("outil : %1").arg(name));
    });
    // Action sur le programme (tracer) : demandée à l'utilisateur, la conversation attend la réponse.
    connect(assistant_, &Assistant::actionRequested, this, [this](const QString& description) {
        endThinking();
        answering_ = false;
        status_->setText(tr("en attente de votre accord"));
        QDialog* dialog = nullptr;
        if (assistant_->fileRequested()) {
            dialog = fileDialog(description, assistant_->fileDiff());
        } else {
            auto* box = new QMessageBox(QMessageBox::Question, tr("Assistant"), description + QStringLiteral("\n\n") + tr("Autoriser ?"),
                                        QMessageBox::Yes | QMessageBox::No, this);
            box->setTextFormat(Qt::PlainText);
            box->setDefaultButton(QMessageBox::Yes);
            dialog = box;
        }
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        connect(&ws_, &Workspace::processChanged, dialog, &QDialog::reject);
        confirmation_ = dialog;
        // Sans fenêtre, personne ne voit la boîte : la demande va au journal (sortie standard), un script y répond.
        if (qApp->property("dollydbg.headless").toBool())
            ws_.log(tr("L'assistant demande votre accord : %1 — ai.confirm(true) l'autorise, ai.confirm(false) la refuse.").arg(description));
        connect(dialog, &QDialog::finished, this, [this, session = session_, confirmation = assistant_->pendingConfirmation()](int choice) {
            if (session != session_ || confirmation != assistant_->pendingConfirmation()) return;
            const bool ok = choice == QMessageBox::Yes;
            append(ok ? tr("action autorisée") : tr("action refusée"), theme::surfaces().TextDim);
            status_->setText(ok ? tr("action en cours…") : tr("réflexion…"));
            assistant_->answerAction(ok, confirmation);
        });
        dialog->open();
    });
    // Réponse complète (ou premier jet) : le texte brut affiché au fil de l'eau est remplacé par sa mise en forme.
    const auto formatAnswer = [this] {
        if (answering_ && answerStart_ >= 0) {
            QTextCursor c(output_->document());
            c.setPosition(std::min(answerStart_, output_->document()->characterCount() - 1));
            c.movePosition(QTextCursor::End, QTextCursor::KeepAnchor);
            QString text = c.selectedText();
            text.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
            c.removeSelectedText();
            if (c.position() > 0) c.insertBlock(); // la sélection commençait par le retour à la ligne
            const int start = c.position();
            insertMarkdown(c, text.trimmed());
            linkInstructions(start);
        }
        answering_ = false;
        answerStart_ = -1;
    };
    // Premier jet : il reste affiché (souvent plus détaillé), la réponse vérifiée arrive dessous.
    connect(assistant_, &Assistant::revising, this, [this, formatAnswer] {
        endThinking();
        formatAnswer();
        append(tr("vérification de la réponse…"), theme::surfaces().TextDim);
        status_->setText(tr("vérification…"));
    });
    connect(assistant_, &Assistant::finished, this, [this, formatAnswer] {
        formatAnswer();
        setBusy(false);
    });
    connect(assistant_, &Assistant::failed, this, [this](const QString& error) {
        append(error, theme::Bad);
        setBusy(false);
        // Rien ne répond (Ollama absent, modèle supprimé…) : la solution sans rien d'autre à installer, dite une fois.
        if (!offerShown_ && !assistantSettings::usingSudoProfile() && !Assistant::onlineServer() && LocalModels::installedIds().isEmpty()) {
            offerShown_ = true;
            append(tr("Installer un modèle gratuit sur cet ordinateur…"), theme::Accent, true, QStringLiteral("install:models"));
        }
    });
    connect(assistant_, &Assistant::serverStarting, this, [this] { status_->setText(tr("chargement du modèle…")); });
    auto& local = LocalModels::instance();
    connect(&local, &LocalModels::serverReady, this, [this] {
        if (assistant_->busy()) status_->setText(tr("réflexion…"));
    });
    // Suivi dans le panneau : la fenêtre peut être fermée pendant le téléchargement.
    connect(&local, &LocalModels::progressed, this, [this](const QString& what, qint64 done, qint64 total) {
        if (!assistant_->busy()) status_->setText(total > 0 ? tr("%1 (%2 %)").arg(what).arg(done * 100 / total) : what);
    });
    connect(&local, &LocalModels::installFinished, this, &AssistantTool::useLocalModel);
    connect(&local, &LocalModels::installFailed, this, [this](const QString& error) {
        if (!assistant_->busy()) status_->setText(QString());
        if (!error.isEmpty()) append(error, theme::Bad);
    });
    connect(&local, &LocalModels::changed, this, [this] {
        if (LocalModels::selected() && !assistant_->busy()) assistant_->listModels();
    });
    // Lua : ai.ask(question, fonction, {panel = true}) pose la question ici, ai.confirm répond aux demandes d'accord.
    auto& hooks = LuaEngine::uiHooks();
    hooks.assistantPanel = [this] { return assistant_; };
    hooks.askPanel = [this](const QString& question) {
        if (assistant_->busy()) return false;
        send(question);
        return true;
    };
    hooks.stopPanel = [this] { stopBtn_->click(); };
    hooks.confirmPanel = [this](bool allowed) {
        if (!confirmation_ || !assistant_->pendingConfirmation()) return false;
        confirmation_->done(allowed ? QMessageBox::Yes : QMessageBox::No);
        return true;
    };
    // Sans fenêtre (--headless) : pas de requête au serveur pour la liste des modèles (elle partirait vers le serveur de
    // l'utilisateur, en ligne peut-être, et resterait en cours à la fermeture) ; le modèle choisi reste affiché.
    if (qApp->property("dollydbg.headless").toBool()) {
        if (!Assistant::model().isEmpty()) fillModels({Assistant::model()});
    } else {
        assistant_->listModels();
    }
}

AssistantTool::~AssistantTool()
{
    auto& hooks = LuaEngine::uiHooks();
    hooks.assistantPanel = {};
    hooks.askPanel = {};
    hooks.stopPanel = {};
    hooks.confirmPanel = {};
}

void AssistantTool::chooseFolder()
{
    if (assistant_->busy()) return;
    const QString start = assistant_->folder().isOpen() ? assistant_->folder().root() : QDir::homePath();
    const QString path = QFileDialog::getExistingDirectory(this, tr("Dossier de travail de l'assistant"), start);
    if (path.isEmpty() || assistant_->busy()) return;
    if (!assistant_->openFolder(path).isEmpty())
        append(tr("Ce dossier ne peut pas être ouvert : choisissez un dossier de projet lisible, pas tout le disque, tout votre dossier "
                  "personnel, ni un dossier du système ou de clés."), theme::Bad);
}

void AssistantTool::refreshFolder()
{
    const WorkFolder& folder = assistant_->folder();
    if (folderRow_->isHidden() == folder.isOpen()) {
        // La conversation change de hauteur : elle reste en bas si elle y était.
        auto* bar = output_->verticalScrollBar();
        const bool atEnd = bar->value() >= bar->maximum() - 4;
        folderRow_->setVisible(folder.isOpen());
        layout()->activate();
        if (atEnd) bar->setValue(bar->maximum());
    }
    const QString path = QDir::toNativeSeparators(folder.root());
    folderPath_->setText(tr("Dossier : %1").arg(QDir(folder.root()).dirName()));
    folderPath_->setToolTip(path);
    folderUndo_->setEnabled(folder.canUndo());
    const QSignalBlocker quiet(folderWrites_);
    folderWrites_->setChecked(assistant_->folderWritesAllowed());
    if (shownFolder_ == folder.root()) return;
    shownFolder_ = folder.root();
    QString notice = folder.isOpen() ? tr("Dossier ouvert : %1").arg(path) : tr("Dossier fermé.");
    if (folder.isOpen() && Assistant::onlineServer())
        notice += QLatin1Char('\n') + tr("Les fichiers qu'il lit sont envoyés à %1.").arg(QUrl(Assistant::serverUrl()).host());
    append(notice, theme::surfaces().TextDim);
}

void AssistantTool::undoFileChange()
{
    if (assistant_->busy()) return;
    QString error;
    const QString path = assistant_->undoFileChange(error);
    if (path.isEmpty()) return;
    if (error.isEmpty()) append(tr("Écriture annulée : %1").arg(path), theme::surfaces().TextDim);
    else append(tr("%1 a changé depuis, ou ne peut pas être rétabli : rien n'a été touché. Les versions précédentes sont dans %2.")
                    .arg(path, QDir::toNativeSeparators(WorkFolder::backupFolder())), theme::Bad);
}

QDialog* AssistantTool::fileDialog(const QString& description, const QString& diff)
{
    auto* dialog = new QDialog(this);
    dialog->setObjectName("AssistantFileRequest");
    dialog->setWindowTitle(tr("Assistant"));
    auto* lay = new QVBoxLayout(dialog);
    auto* what = new QLabel(description);
    what->setTextFormat(Qt::PlainText);
    what->setWordWrap(true);
    lay->addWidget(what);
    if (!diff.isEmpty()) {
        auto* view = new QPlainTextEdit;
        view->setObjectName("AssistantFileDiff");
        view->setAccessibleName(tr("Différences"));
        view->setReadOnly(true);
        view->setLineWrapMode(QPlainTextEdit::NoWrap);
        view->setFont(theme::monospaceFont());
        QTextCursor c(view->document());
        bool first = true;
        for (const QString& line : diff.split(QLatin1Char('\n'))) {
            QTextCharFormat f;
            f.setForeground(line.startsWith(QLatin1Char('+'))   ? theme::Good
                            : line.startsWith(QLatin1Char('-')) ? theme::Bad
                            : line.startsWith(QLatin1Char('@')) ? theme::surfaces().TextDim
                                                                : theme::surfaces().Text);
            if (!first) c.insertBlock();
            first = false;
            c.insertText(line, f);
        }
        lay->addWidget(view, 1);
        dialog->resize(760, 480);
    }
    auto* buttons = new QDialogButtonBox;
    auto* yes = buttons->addButton(tr("Autoriser"), QDialogButtonBox::AcceptRole);
    auto* no = buttons->addButton(tr("Refuser"), QDialogButtonBox::RejectRole);
    // Entrée frappée dans la conversation au moment où la demande s'ouvre : elle ne doit rien écrire.
    yes->setAutoDefault(false);
    no->setDefault(true);
    connect(buttons, &QDialogButtonBox::accepted, dialog, [dialog] { dialog->done(QMessageBox::Yes); });
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    lay->addWidget(buttons);
    no->setFocus();
    return dialog;
}

void insertMarkdown(QTextCursor& cursor, const QString& markdown)
{
    const auto& surfaces = theme::surfaces();
    QTextCharFormat plain;
    plain.setForeground(surfaces.Text);
    QTextCharFormat code = plain;
    code.setForeground(theme::code::Call);
    QTextCharFormat block = plain; // bloc de code
    block.setForeground(theme::Comment);
    // Une ligne : `code`, puis **gras** hors du code. Un astérisque seul (rbp*4) reste tel quel.
    auto inlineText = [&](const QString& line, QTextCharFormat base) {
        bool bold = false;
        for (qsizetype i = 0; i < line.size();) {
            if (line[i] == QLatin1Char('`')) {
                const qsizetype end = line.indexOf(QLatin1Char('`'), i + 1);
                if (end > i + 1) {
                    QTextCharFormat f = code;
                    f.setFontWeight(bold ? QFont::Bold : QFont::Normal);
                    cursor.insertText(line.mid(i + 1, end - i - 1), f);
                    i = end + 1;
                    continue;
                }
            }
            if (line.mid(i, 2) == QLatin1String("**") && (bold || line.indexOf(QLatin1String("**"), i + 2) > i + 2)) {
                bold = !bold;
                i += 2;
                continue;
            }
            qsizetype next = i + 1;
            while (next < line.size() && line[next] != QLatin1Char('`') && line.mid(next, 2) != QLatin1String("**")) ++next;
            QTextCharFormat f = base;
            if (bold) f.setFontWeight(QFont::Bold);
            cursor.insertText(line.mid(i, next - i), f);
            i = next;
        }
    };
    static const QRegularExpression heading(QStringLiteral("^#{1,6}\\s+"));
    static const QRegularExpression bullet(QStringLiteral("^(\\s*)[-*+]\\s+"));
    bool inCode = false, first = true;
    for (const QString& line : markdown.split(QLatin1Char('\n'))) {
        if (line.trimmed().startsWith(QLatin1String("```"))) {
            inCode = !inCode; // la ligne de clôture n'est pas écrite
            continue;
        }
        if (!first) cursor.insertBlock();
        first = false;
        if (inCode) {
            cursor.insertText(line, block);
            continue;
        }
        if (auto m = heading.match(line); m.hasMatch()) {
            QTextCharFormat f = plain;
            f.setFontWeight(QFont::Bold);
            f.setForeground(theme::Accent);
            inlineText(line.mid(m.capturedLength()), f);
        } else if (auto b = bullet.match(line); b.hasMatch()) {
            cursor.insertText(b.captured(1) + QStringLiteral("• "), plain);
            inlineText(line.mid(b.capturedLength()), plain);
        } else if (line.trimmed() == QLatin1String("---")) {
            // trait de séparation : une ligne vide suffit
        } else
            inlineText(line, plain);
    }
}

void AssistantTool::fillModels(const QStringList& names)
{
    QStringList recent;
    for (const QString& name : assistantSettings::value("recentModels").toStringList())
        if (names.contains(name)) recent << name;
    models_->blockSignals(true);
    models_->clear();
    auto* model = qobject_cast<QStandardItemModel*>(models_->model());
    auto header = [&](const QString& title) {
        auto* item = new QStandardItem(title);
        item->setFlags(Qt::NoItemFlags); // ni choisi ni parcouru au clavier
        QFont bold = item->font();
        bold.setBold(true);
        item->setFont(bold);
        model->appendRow(item);
    };
    auto entry = [&](const QString& name) {
        models_->addItem(name, name);
        if (const QString price = priceText(name); !price.isEmpty()) {
            models_->setItemData(models_->count() - 1, price, kPriceRole);
            models_->setItemData(models_->count() - 1,
                                 Assistant::isFree(name) ? tr("Gratuit (d'après le service)")
                                                         : tr("%1 par million de jetons (entrée / sortie)").arg(price),
                                 Qt::ToolTipRole);
        }
    };
    listed_ = names;
    QStringList free;
    bool priced = false;
    for (const QString& name : names) {
        if (Assistant::isFree(name)) free << name;
        priced = priced || Assistant::price(name) || Assistant::isFree(name);
    }
    order_->setVisible(priced);
    const int order = priced ? order_->currentIndex() : 0;
    if (order > 0) { // gratuits seuls, ou par prix (inconnus à la fin)
        QStringList shown = order == 1 ? free : names;
        auto cost = [](const QString& name) {
            if (Assistant::isFree(name)) return 0.0;
            const auto p = Assistant::price(name);
            return p ? p->first + p->second : -1.0;
        };
        std::stable_sort(shown.begin(), shown.end(), [&](const QString& a, const QString& b) {
            const double x = cost(a), y = cost(b);
            if ((x < 0) != (y < 0)) return y < 0;
            if (x != y) return order == 3 ? x > y : x < y;
            return a.compare(b, Qt::CaseInsensitive) < 0;
        });
        if (shown.isEmpty()) header(tr("aucun modèle gratuit"));
        for (const QString& name : std::as_const(shown)) entry(name);
        if (auto* list = qobject_cast<QStringListModel*>(models_->lineEdit()->completer()->model())) list->setStringList(shown);
        models_->blockSignals(false);
        models_->view()->setMinimumWidth(models_->view()->sizeHintForColumn(0) + 24);
        return;
    }
    // Fournisseurs : « fournisseur/modèle » (OpenRouter). Une courte liste (Ollama, llama.cpp) reste telle quelle.
    QMap<QString, QStringList> providers;
    for (const QString& name : names) {
        const qsizetype slash = name.indexOf(QLatin1Char('/'));
        providers[slash > 0 ? name.left(slash).remove(QLatin1Char('~')).toLower() : QString()] << name;
    }
    if (names.size() <= 20 || providers.size() < 3) {
        for (const QString& name : names) entry(name);
    } else {
        if (!recent.isEmpty()) {
            header(tr("Récents"));
            for (const QString& name : std::as_const(recent)) entry(name);
        }
        if (!free.isEmpty()) {
            free.sort(Qt::CaseInsensitive);
            header(tr("Gratuits — %n modèle(s)", nullptr, int(free.size())));
            for (const QString& name : std::as_const(free)) entry(name);
        }
        for (auto it = providers.begin(); it != providers.end(); ++it) {
            QStringList list = it.value();
            list.sort(Qt::CaseInsensitive);
            header(tr("%1 — %n modèle(s)", nullptr, int(list.size())).arg(it.key().isEmpty() ? tr("autres") : it.key()));
            for (const QString& name : std::as_const(list)) entry(name);
        }
    }
    if (auto* list = qobject_cast<QStringListModel*>(models_->lineEdit()->completer()->model())) list->setStringList(names);
    models_->blockSignals(false);
    // Liste assez large pour le nom et le prix.
    models_->view()->setMinimumWidth(models_->view()->sizeHintForColumn(0) + 24);
}

void AssistantTool::chooseModel(int index)
{
    const QString name = models_->itemData(index).toString();
    if (name.isEmpty()) return; // titre de fournisseur
    models_->blockSignals(true);
    models_->setCurrentIndex(index);
    models_->blockSignals(false);
    Assistant::setModel(name);
    QStringList recent = assistantSettings::value("recentModels").toStringList();
    recent.removeAll(name);
    recent.prepend(name);
    assistantSettings::setValue("recentModels", recent.mid(0, 6));
}

QString AssistantTool::onlineNotice()
{
    return tr("Assistant en ligne (%1) : le désassemblage, les chaînes, la mémoire et l'état du débogueur qu'il lit sont envoyés à "
              "ce service.").arg(QUrl(Assistant::serverUrl()).host());
}

QString AssistantTool::conversationText() const
{
    QString out;
    for (QTextBlock block = output_->document()->begin(); block.isValid(); block = block.next()) {
        if (block.blockFormat().hasProperty(kThoughtProperty)) continue; // réflexion dépliée : recopiée sous son lien
        out += block.text() + QLatin1Char('\n');
        for (auto it = block.begin(); !it.atEnd(); ++it) {
            const QString href = it.fragment().charFormat().anchorHref();
            const bool thought = href.startsWith(QLatin1String("think:"));
            if (!href.startsWith(QLatin1String("result:")) && !thought) continue;
            const int index = href.section(QLatin1Char(':'), 1).toInt();
            if (index >= 0 && index < results_.size()) out += QStringLiteral("```\n%1\n```\n").arg(results_[index].text);
            break;
        }
    }
    return out.trimmed() + QLatin1Char('\n');
}

// Adresse du serveur et clé d'API (facultative : un serveur local n'en demande pas). La clé est rangée pour cette
// adresse seulement : elle n'est jamais envoyée à un autre serveur.
void AssistantTool::editServer()
{
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Serveur de modèles"));
    // Adresses déjà choisies (l'actuelle en tête) et services connus ; une autre adresse se tape directement.
    auto* url = new QComboBox;
    url->setEditable(true);
    url->setInsertPolicy(QComboBox::NoInsert);
    QStringList servers = Assistant::knownServers();
    servers.removeAll(Assistant::serverUrl());
    servers.prepend(Assistant::serverUrl());
    url->addItems(servers);
    url->setAccessibleName(tr("Adresse du serveur"));
    url->setMinimumWidth(360);
    auto* key = new QLineEdit(Assistant::apiKeyFromEnvironment() ? QString() : Assistant::apiKey());
    key->setAccessibleName(tr("Clé d'API"));
    key->setEchoMode(QLineEdit::Password);
    key->setPlaceholderText(tr("Aucune (serveur local)"));
    key->setEnabled(!Assistant::apiKeyFromEnvironment());
    auto* help = new QLabel(tr("Choisir dans la liste ou taper une adresse : serveur local (http://hôte:port, ou chemin de son socket "
                               "unix:/run/…), modèles installés par DollyDbg (dollydbg:local) ou service en ligne compatible OpenAI, avec sa clé.<br>"
                               "Avec un service en ligne, le code et la mémoire étudiés lui sont envoyés."));
    help->setWordWrap(true);
    help->setForegroundRole(QPalette::PlaceholderText);
    auto* form = new QFormLayout(&dialog);
    // La clé suit l'adresse : celle déjà rangée pour l'adresse choisie, ou rien.
    if (!Assistant::apiKeyFromEnvironment())
        connect(url, &QComboBox::currentTextChanged, key, [key](const QString& server) { key->setText(Assistant::apiKey(server)); });
    form->addRow(tr("Adresse :"), url);
    form->addRow(tr("Clé d'API :"), key);
    if (Assistant::apiKeyFromEnvironment()) {
        auto* env = new QLabel(tr("La variable d'environnement DOLLYDBG_API_KEY fournit la clé."));
        env->setWordWrap(true);
        form->addRow(QString(), env);
    }
    // Appels d'outils par question : au-delà, le modèle doit répondre avec ce qu'il a (« continue » relance un budget neuf).
    auto* rounds = new QSpinBox;
    rounds->setObjectName("AssistantMaxRounds");
    rounds->setRange(0, 500);
    rounds->setSpecialValueText(tr("automatique (16 en local, 48 en ligne)"));
    rounds->setValue(Assistant::maxRoundsSetting());
    rounds->setToolTip(tr("Allers-retours d'outils permis pour une question. Un petit modèle qui tourne en rond est arrêté plus tôt "
                          "avec une valeur basse ; un défi long en demande davantage."));
    form->addRow(tr("Appels d'outils par question :"), rounds);
    form->addRow(help);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    form->addRow(buttons);
    if (dialog.exec() != QDialog::Accepted || url->currentText().trimmed().isEmpty()) return;
    const bool changed = url->currentText().trimmed() != Assistant::serverUrl();
    Assistant::setServerUrl(url->currentText());
    Assistant::rememberServer(url->currentText());
    if (!Assistant::apiKeyFromEnvironment()) Assistant::setApiKey(key->text());
    Assistant::setMaxRoundsSetting(rounds->value());
    if (changed)
        append(Assistant::onlineServer() ? onlineNotice() : tr("Serveur local (%1) : rien n'est envoyé ailleurs.").arg(Assistant::serverUrl()),
               theme::surfaces().TextDim);
    assistant_->listModels();
}

void AssistantTool::showLocalModels()
{
    if (!localModels_) {
        localModels_ = new LocalModelsDialog(this);
        connect(localModels_, &LocalModelsDialog::modelChosen, this, &AssistantTool::useLocalModel);
    }
    localModels_->show();
    localModels_->raise();
    localModels_->activateWindow();
}

void AssistantTool::useLocalModel(const QString& id)
{
    const auto* model = LocalModels::find(id);
    if (!model) return;
    if (assistant_->busy()) { // la réponse en cours vient de l'autre serveur
        append(tr("%1 est installé : choisissez-le dans « Modèles gratuits… » après cette réponse.").arg(model->title), theme::surfaces().TextDim);
        return;
    }
    Assistant::setServerUrl(LocalModels::address());
    Assistant::rememberServer(LocalModels::address());
    Assistant::setModel(id);
    assistant_->listModels();
    append(tr("%1 est utilisé, sur cet ordinateur : rien n'est envoyé ailleurs. Il se charge à la première question.").arg(model->title),
           theme::surfaces().TextDim);
}

void AssistantTool::activateLink(const QUrl& link)
{
    if (link.scheme() == QLatin1String("install")) return showLocalModels();
    const QString path = link.path();
    if (link.scheme() == QLatin1String("cpu")) {
        bool ok = false;
        const quint64 address = path.section('/', 1).toULongLong(&ok, 16);
        if (!ok) return;
        if (path.section('/', 0, 0) != QString::number(session_)) {
            status_->setText(tr("Cette adresse appartient à une session précédente."));
            return;
        }
        if (ws_.isOpen()) emit ws_.codeRequested(address);
        return;
    }
    bool ok = false;
    const int row = path.toInt(&ok);
    if (!ok || row < 0 || row >= results_.size()) return;
    if (link.scheme() == QLatin1String("think")) return toggleThought(row);
    if (link.scheme() != QLatin1String("result")) return;
    if (row == visibleResult_) {
        markOpenResult(row, false);
        visibleResult_ = -1;
        detail_->hide();
        return;
    }
    if (visibleResult_ >= 0) markOpenResult(visibleResult_, false);
    visibleResult_ = row;
    markOpenResult(row, true);
    const auto& result = results_[row];
    detail_->setPlainText(result.text);
    if (result.disassembly) {
        QTextCursor c(detail_->document());
        auto it = instructionLine.globalMatch(result.text);
        while (it.hasNext()) {
            const auto m = it.next();
            c.setPosition(m.capturedStart(1));
            c.setPosition(m.capturedEnd(1), QTextCursor::KeepAnchor);
            c.mergeCharFormat(linkFormat(cpuLink(result.session, m.captured(1).toULongLong(nullptr, 16))));
        }
    }
    detail_->show();
}

void AssistantTool::linkInstructions(int from)
{
    if (instructions_.isEmpty()) return;
    static const QRegularExpression number(QStringLiteral(R"(\b(?:0x)?([0-9a-f]{1,16})\b)"), QRegularExpression::CaseInsensitiveOption);
    QTextCursor c(output_->document());
    c.setPosition(from);
    c.movePosition(QTextCursor::End, QTextCursor::KeepAnchor);
    auto it = number.globalMatch(c.selectedText());
    while (it.hasNext()) {
        const auto m = it.next();
        const quint64 address = m.captured(1).toULongLong(nullptr, 16);
        if (!instructions_.contains(address)) continue;
        c.setPosition(from + m.capturedStart());
        c.setPosition(from + m.capturedEnd(), QTextCursor::KeepAnchor);
        c.mergeCharFormat(linkFormat(cpuLink(session_, address)));
    }
}

void AssistantTool::append(const QString& text, const QColor& color, bool newBlock, const QString& link)
{
    auto* bar = output_->verticalScrollBar();
    const bool atEnd = bar->value() >= bar->maximum() - 4;
    QTextCharFormat f;
    f.setForeground(color);
    if (!link.isEmpty()) f.merge(linkFormat(link));
    QTextCursor c(output_->document());
    c.movePosition(QTextCursor::End);
    if (newBlock && !output_->document()->isEmpty()) c.insertBlock(QTextBlockFormat(), QTextCharFormat()); // sans le retrait d'une réflexion dépliée
    c.insertText(text, f);
    if (atEnd) bar->setValue(bar->maximum()); // ne ramène pas en bas quelqu'un qui relit plus haut
}

// La réflexion en cours est close : la suivante (après un appel d'outil) aura son propre lien.
void AssistantTool::endThinking()
{
    if (thinkingResult_ >= 0) setLinkText(QStringLiteral("think:%1").arg(thinkingResult_), thoughtLabel(thinkingResult_));
    thinkingResult_ = -1;
}

QString AssistantTool::thoughtLabel(int row) const
{
    const QString& text = results_.value(row).text;
    const QString arrow = openThoughts_.contains(row) ? QStringLiteral("▾ ") : QStringLiteral("▸ ");
    if (row == thinkingResult_ || text.isEmpty()) return arrow + tr("réflexion du modèle");
    return arrow + tr("réflexion du modèle (%n mot(s))", nullptr, int(text.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts).size()));
}

QTextBlock AssistantTool::thoughtBlock(int row) const
{
    for (QTextBlock b = output_->document()->begin(); b.isValid(); b = b.next())
        if (b.blockFormat().intProperty(kThoughtProperty) == row + 1) return b;
    return {};
}

void AssistantTool::setLinkText(const QString& href, const QString& text)
{
    for (QTextBlock b = output_->document()->begin(); b.isValid(); b = b.next())
        for (auto it = b.begin(); !it.atEnd(); ++it) {
            const QTextFragment frag = it.fragment();
            if (frag.charFormat().anchorHref() != href) continue;
            const int before = output_->document()->characterCount();
            QTextCursor c(output_->document());
            c.setPosition(frag.position());
            c.setPosition(frag.position() + frag.length(), QTextCursor::KeepAnchor);
            c.insertText(text, frag.charFormat());
            if (frag.position() < answerStart_) answerStart_ += output_->document()->characterCount() - before;
            return;
        }
}

void AssistantTool::markOpenResult(int row, bool open)
{
    const QString href = QStringLiteral("result:%1").arg(row);
    for (QTextBlock b = output_->document()->begin(); b.isValid(); b = b.next())
        for (auto it = b.begin(); !it.atEnd(); ++it) {
            const QTextFragment frag = it.fragment();
            if (frag.charFormat().anchorHref() != href) continue;
            QTextCursor c(output_->document());
            c.setPosition(frag.position());
            c.setPosition(frag.position() + frag.length(), QTextCursor::KeepAnchor);
            QTextCharFormat f;
            if (open) f.setBackground(theme::code::Selection);
            else f.setBackground(Qt::transparent);
            c.mergeCharFormat(f);
            return;
        }
}

void AssistantTool::toggleThought(int row)
{
    const QString href = QStringLiteral("think:%1").arg(row);
    const int before = output_->document()->characterCount();
    int at = -1; // position du changement, pour décaler le début de la réponse en cours
    if (openThoughts_.contains(row)) {
        openThoughts_.remove(row);
        const QTextBlock block = thoughtBlock(row);
        if (block.isValid()) {
            at = block.position();
            QTextCursor c(output_->document());
            c.setPosition(block.position() - 1); // avec le saut de bloc qui le précède
            c.setPosition(block.position() + block.length() - 1, QTextCursor::KeepAnchor);
            c.removeSelectedText();
        }
    } else {
        QTextBlock linkBlock;
        for (QTextBlock b = output_->document()->begin(); b.isValid() && !linkBlock.isValid(); b = b.next())
            for (auto it = b.begin(); !it.atEnd(); ++it)
                if (it.fragment().charFormat().anchorHref() == href) {
                    linkBlock = b;
                    break;
                }
        if (!linkBlock.isValid()) return;
        openThoughts_.insert(row);
        QTextCursor c(linkBlock);
        c.movePosition(QTextCursor::EndOfBlock);
        at = c.position();
        QTextBlockFormat bf;
        bf.setLeftMargin(16);
        bf.setProperty(kThoughtProperty, row + 1);
        QTextCharFormat f;
        f.setForeground(theme::surfaces().TextDim);
        c.insertBlock(bf, f);
        c.insertText(QString(results_[row].text).replace(QLatin1Char('\n'), QChar::LineSeparator), f);
    }
    if (at >= 0 && at < answerStart_) answerStart_ += output_->document()->characterCount() - before;
    setLinkText(href, thoughtLabel(row));
}

void AssistantTool::setBusy(bool busy)
{
    endThinking();
    sendBtn_->setEnabled(!busy);
    stopBtn_->setEnabled(busy);
    coreBtn_->setEnabled(!busy);
    whyBtn_->setEnabled(!busy && !assistant_->offline() && ws_.stopped());
    answering_ = false;
    answerStart_ = -1;
    if (!busy) status_->setText(QString());
}

void AssistantTool::send(const QString& question, bool explainStop)
{
    QString q = question.trimmed();
    if (q.isEmpty() || assistant_->busy()) return;
    instructions_.clear();
    if (explainStop) {
        if (!ws_.stopped()) return;
        const auto stop = ws_.debugger()->lastStop();
        if (!stop) return;
        instructions_.insert(stop->address);
        q += QLatin1Char('\n') + assistant_->stopSummary(*stop);
    } else if (question == input_->toPlainText()) input_->clear();
    if (showSessionLabel_) {
        QString label = ws_.processLabel();
        const auto& instruction = assistant_->elfInstruction();
        if (!instruction.isEmpty())
            label = tr("Sélection ELF — %1, décalage fichier %2\n%3  %4")
                        .arg(instruction["file"].toString(), instruction["file_offset"].toString(),
                             instruction["bytes"].toString(), instruction["instruction"].toString());
        else if (assistant_->offline()) label = tr("Fichier core — %1").arg(QFileInfo(assistant_->coreFile()).fileName());
        append(label, theme::surfaces().TextDim);
        showSessionLabel_ = false;
    }
    append(QString(), theme::Accent);
    const int start = output_->document()->characterCount() - 1;
    append(QStringLiteral("> ") + q, theme::Accent);
    if (explainStop) linkInstructions(start);
    setBusy(true);
    status_->setText(tr("envoi…"));
    assistant_->ask(q);
}

bool AssistantTool::eventFilter(QObject* obj, QEvent* e)
{
    if (obj == input_ && e->type() == QEvent::KeyPress) {
        auto* k = static_cast<QKeyEvent*>(e);
        if ((k->key() == Qt::Key_Return || k->key() == Qt::Key_Enter) && !(k->modifiers() & Qt::ShiftModifier)) {
            send(input_->toPlainText());
            return true;
        }
    }
    return QWidget::eventFilter(obj, e);
}

QWidget* createAssistantTool(Workspace& ws) { return new AssistantTool(ws); }
