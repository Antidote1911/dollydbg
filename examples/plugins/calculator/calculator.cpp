// Calculatrice de programmeur. Les expressions restent éditables et sont relues à chaque arrêt.
#include "dollydbgplugin.h"
#include "expression.hpp"
#include "symbols.hpp"
#include "theme.h"
#include "workspace.h"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QGridLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMap>
#include <QMenu>
#include <QPushButton>
#include <QScrollArea>
#include <QShortcut>
#include <QSpinBox>
#include <QToolButton>
#include <QVBoxLayout>

#include <array>
#include <bit>

namespace {

class CalculatorTool final : public QScrollArea {
public:
    explicit CalculatorTool(Workspace& ws) : ws_(ws)
    {
        setWidgetResizable(true);
        setFrameShape(QFrame::NoFrame);
        auto* panel = new QWidget;
        auto* lay = new QVBoxLayout(panel);
        lay->setContentsMargins(7, 5, 7, 5);
        lay->setSpacing(4);
        buildInput(lay);
        buildResults(lay);
        buildBits(lay);
        buildKeypad(lay);
        buildAddress(lay);
        lay->addStretch();
        panel->setObjectName("calculatorPanel");
        panel->setStyleSheet("QWidget#calculatorPanel { background: " + theme::surfaces().Panel.name() + "; }"
                             "QToolButton[popupMode=InstantPopup] { padding-right: 10px; }"
                             "QComboBox, QLineEdit, QSpinBox { padding-top: 2px; padding-bottom: 2px; }");
        setWidget(panel);
        setFocusProxy(input_);

        connect(input_, &QLineEdit::textChanged, this, &CalculatorTool::evaluate);
        connect(input_, &QLineEdit::returnPressed, this, &CalculatorTool::remember);
        connect(width_, &QComboBox::currentIndexChanged, this, &CalculatorTool::updateFormat);
        connect(base_, &QComboBox::currentIndexChanged, this, &CalculatorTool::updateFormat);
        connect(&ws_, &Workspace::processChanged, this, &CalculatorTool::evaluate);
        connect(&ws_, &Workspace::debugStateChanged, this, &CalculatorTool::evaluate);
        connect(&ws_, &Workspace::stopStateChanged, this, &CalculatorTool::evaluate);
        connect(&ws_, &Workspace::labelsChanged, this, &CalculatorTool::evaluate);
        connect(&ws_, &Workspace::analysisFinished, this, &CalculatorTool::evaluate);
        updateFormat();
    }

private:
    int bits() const { return width_->currentData().toInt(); }
    int base() const { return base_->currentData().toInt(); }

    void buildInput(QVBoxLayout* lay)
    {
        auto* bar = new QHBoxLayout;
        base_ = new QComboBox;
        base_->setObjectName("calcBase");
        base_->setAccessibleName(tr("Base de saisie"));
        base_->setToolTip(tr("Base des nombres sans préfixe. Utilisez 0x, #, 0b ou 0o pour imposer la base."));
        base_->addItem("HEX", 16);
        base_->addItem("DEC", 10);
        base_->addItem("BIN", 2);
        base_->addItem("OCT", 8);
        width_ = new QComboBox;
        width_->setObjectName("calcWidth");
        width_->setAccessibleName(tr("Taille du mot"));
        width_->setToolTip(tr("Chaque opération est limitée au nombre de bits choisi."));
        for (int n : {8, 16, 32, 64}) width_->addItem(tr("%1 bits").arg(n), n);
        width_->setCurrentIndex(3);
        bar->addWidget(base_);
        bar->addWidget(width_);
        bar->addStretch();

        auto menuButton = [&](const QString& name, const QString& text) {
            auto* button = new QToolButton;
            button->setObjectName(name);
            button->setText(text);
            button->setFocusPolicy(Qt::TabFocus);
            button->setMenu(new QMenu(button));
            button->setPopupMode(QToolButton::InstantPopup);
            bar->addWidget(button);
            return button;
        };
        registers_ = menuButton("calcRegisters", tr("Registres"));
        registers_->setToolTip(tr("Insérer un registre du thread arrêté"));
        connect(registers_->menu(), &QMenu::aboutToShow, this, &CalculatorTool::fillRegisters);
        history_ = menuButton("calcHistory", tr("Historique"));
        history_->setToolTip(tr("Rappeler un calcul validé avec Entrée ou ="));
        connect(history_->menu(), &QMenu::aboutToShow, this, &CalculatorTool::fillHistory);
        lay->addLayout(bar);

        auto* row = new QHBoxLayout;
        input_ = new QLineEdit;
        input_->setObjectName("calcExpression");
        input_->setAccessibleName(tr("Expression"));
        input_->setPlaceholderText(tr("Expression, ex. ror(0x81, 1)"));
        input_->setToolTip(tr("Exemples : rax + 10, [rsp + 8], rol(0x81, 1), 0xFF ^ 3. Entrée conserve le calcul."));
        input_->setClearButtonEnabled(true);
        input_->setFont(theme::monospaceFont());
        auto* equals = new QPushButton("=");
        equals->setObjectName("calcEquals");
        equals->setToolTip(tr("Valider et ajouter à l'historique (Entrée)"));
        equals->setAccessibleName(equals->toolTip());
        equals->setStyleSheet("QPushButton { background: #e68a35; color: #141416; font-weight: bold; }"
                              "QPushButton:pressed { background: #f5ad69; }");
        connect(equals, &QPushButton::clicked, this, &CalculatorTool::remember);
        auto* confirm = new QShortcut(Qt::Key_Equal, input_);
        confirm->setContext(Qt::WidgetShortcut);
        connect(confirm, &QShortcut::activated, this, &CalculatorTool::remember);
        row->addWidget(input_, 1);
        row->addWidget(equals);
        lay->addLayout(row);
    }

    QToolButton* copyButton(const QString& title)
    {
        auto* button = theme::iconButton("copy", tr("Copier %1").arg(title));
        button->setIconSize(QSize(14, 14));
        button->setStyleSheet("QToolButton { padding: 0 3px; }");
        return button;
    }

    void buildResults(QVBoxLayout* lay)
    {
        auto* grid = new QGridLayout;
        grid->setVerticalSpacing(0);
        grid->setColumnStretch(1, 1);
        error_ = new QLabel;
        error_->setObjectName("calcError");
        error_->setTextFormat(Qt::PlainText);
        error_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        error_->setStyleSheet("color: #e68a35;");
        grid->addWidget(error_, 0, 1);
        auto add = [&](int row, const QString& title, const QString& id) {
            auto* label = new QLabel(title);
            auto* field = new QLabel;
            field->setObjectName(id);
            field->setTextFormat(Qt::PlainText);
            field->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
            field->setFont(theme::monospaceFont());
            field->setAccessibleName(title);
            field->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
            if (!row) {
                QFont font = field->font();
                font.setBold(true);
                font.setPointSize(font.pointSize() + 2);
                field->setFont(font);
                field->setStyleSheet("color: #e68a35;");
            }
            auto* copy = copyButton(title);
            copy->setObjectName(id + "Copy");
            connect(copy, &QToolButton::clicked, field, [field] {
                if (!field->text().isEmpty()) QApplication::clipboard()->setText(field->text());
            });
            if (id == "calcFloat") {
                floatLabel_ = label;
                floatCopy_ = copy;
            }
            grid->addWidget(label, row, 0);
            grid->addWidget(field, row, 1);
            grid->addWidget(copy, row, 2);
            return field;
        };
        hex_ = add(0, "HEX", "calcHex");
        decimal_ = add(1, "DEC", "calcDecimal");
        signed_ = add(2, tr("Signé"), "calcSigned");
        octal_ = add(3, "OCT", "calcOctal");
        floating_ = add(4, tr("Flottant"), "calcFloat");
        lay->addLayout(grid);
    }

    void buildBits(QVBoxLayout* lay)
    {
        auto* grid = new QGridLayout;
        bitGrid_ = grid;
        grid->setSpacing(0);
        auto* label = new QLabel("BIN");
        label->setToolTip(tr("Cliquer sur un bit pour modifier le résultat. Ctrl+Z restaure la formule."));
        grid->addWidget(label, 0, 0, 2, 1);
        auto* copy = copyButton("BIN");
        copy->setObjectName("calcBinaryCopy");
        connect(copy, &QToolButton::clicked, this, [this] {
            if (value_) QApplication::clipboard()->setText(QString::number(*value_, 2).rightJustified(bits(), '0'));
        });
        grid->addWidget(copy, 0, 40, 2, 1);
        for (int i = 0; i < 64; ++i) {
            auto* bit = new QToolButton;
            bit->setObjectName(QStringLiteral("calcBit%1").arg(i));
            bit->setToolTip(tr("Inverser le bit %1").arg(i));
            bit->setAccessibleName(bit->toolTip());
            bit->setCheckable(true);
            bit->setFont(theme::monospaceFont());
            bit->setMinimumWidth(bit->fontMetrics().horizontalAdvance('0') + 1);
            bit->setStyleSheet("QToolButton { padding: 0; border-radius: 1px; border: 0; }"
                               "QToolButton:checked { color: #e68a35; font-weight: bold; }");
            connect(bit, &QToolButton::clicked, this, [this, i] {
                const auto n = value_.value_or(0) ^ (uint64_t{1} << i);
                input_->selectAll();
                insert(QString::number(n, base()).toUpper());
            });
            const int column = 31 - (i % 32);
            const int pos = 1 + column + column / 4;
            grid->addWidget(bit, 1 - i / 32, pos);
            bit->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
            bitButtons_[i] = bit;
        }

        lay->addLayout(grid);
    }

    void insert(const QString& text)
    {
        input_->insert(text);
        input_->setFocus();
    }

    // Les boutons unaires gardent la formule, notamment les registres à relire au prochain arrêt.
    void wrap(const QString& name, bool withCount)
    {
        if (!input_->hasSelectedText()) input_->selectAll();
        const QString argument = input_->selectedText();
        const QString suffix = withCount ? QStringLiteral(", #%1)").arg(count_->value()) : QStringLiteral(")");
        insert(name.toLower() + "(" + argument + suffix);
        if (argument.isEmpty()) input_->setCursorPosition(input_->cursorPosition() - suffix.size());
    }

    void buildKeypad(QVBoxLayout* lay)
    {
        auto* pad = new QWidget;
        pad->setStyleSheet("QPushButton { padding: 2px; } QPushButton[digit=true] { font-weight: bold; }"
                           "QPushButton:hover { border-color: #e68a35; }");
        auto* grid = new QGridLayout(pad);
        grid->setContentsMargins(0, 0, 0, 0);
        grid->setSpacing(2);
        auto key = [&](int row, int col, const QString& text, const QString& tip, auto click) {
            auto* button = new QPushButton(text);
            button->setObjectName("calcKey" + text);
            // Un clic doit conserver la sélection dans la formule, notamment juste après « = ».
            button->setFocusPolicy(Qt::TabFocus);
            button->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
            button->setMinimumWidth(button->fontMetrics().horizontalAdvance(text) + 9);
            button->setToolTip(tip);
            button->setAccessibleName(tip.isEmpty() ? text : tip);
            connect(button, &QPushButton::clicked, this, click);
            grid->addWidget(button, row, col);
            return button;
        };
        for (int i = 0; i < 6; ++i) grid->setColumnStretch(i, 1);
        count_ = new QSpinBox;
        count_->setObjectName("calcCount");
        count_->setRange(0, 255);
        count_->setValue(1);
        count_->setSuffix(" b");
        count_->setAlignment(Qt::AlignCenter);
        count_->setStyleSheet("QSpinBox { padding: 2px 0; }");
        count_->setToolTip(tr("Nombre de bits à décaler ou à tourner, toujours en décimal"));
        count_->setAccessibleName(count_->toolTip());
        grid->addWidget(count_, 0, 0);
        const QStringList shifts{"ROL", "ROR", "SHL", "SHR", "SAR"};
        const QStringList hints{tr("Rotation à gauche"), tr("Rotation à droite"), tr("Décalage à gauche"),
                                tr("Décalage logique à droite"), tr("Décalage arithmétique à droite")};
        for (int i = 0; i < shifts.size(); ++i) {
            const QString op = shifts[i];
            key(0, i + 1, op, hints[i], [this, op] { wrap(op, true); });
        }
        const QStringList keys{
            "A", "B", "C", "D", "E", "F",
            "7", "8", "9", "÷", "%", "XOR",
            "4", "5", "6", "×", "(", "AND",
            "1", "2", "3", "−", ")", "OR",
            "0", "⌫", "CE", "+", "NOT", "BSWAP"
        };
        const QMap<QString, QString> ops{{"÷", "/"}, {"×", "*"}, {"−", "-"}, {"%", "%"}, {"+", "+"},
                                         {"XOR", "^"}, {"AND", "&"}, {"OR", "|"}};
        const QMap<QString, QString> hintsByKey{
            {"÷", tr("Division entière non signée")}, {"%", tr("Reste de la division non signée")},
            {"NOT", tr("Inverser tous les bits")}, {"BSWAP", tr("Inverser l'ordre des octets")},
            {"⌫", tr("Effacer le caractère précédent")}, {"CE", tr("Effacer")}};
        for (int i = 0; i < keys.size(); ++i) {
            const auto text = keys[i], op = ops.value(text);
            auto* button = key(1 + i / 6, i % 6, text, hintsByKey.value(text), [this, text, op] {
                if (text == "NOT" || text == "BSWAP") wrap(text, false);
                else if (text == "CE") input_->clear();
                else if (text == "⌫") input_->backspace();
                else if (!op.isEmpty()) {
                    if (input_->hasSelectedText() && input_->selectedText() == input_->text())
                        insert("(" + input_->text() + ")");
                    insert(input_->text().isEmpty() ? op : " " + op + " ");
                } else insert(text);
                input_->setFocus();
            });
            bool ok = false;
            const int digit = text.toInt(&ok, 16);
            if (ok && digit < 16) {
                digits_[digit] = button;
                button->setProperty("digit", true);
            }
        }
        lay->addWidget(pad);
    }

    void buildAddress(QVBoxLayout* lay)
    {
        navigation_ = new QWidget;
        auto* row = new QHBoxLayout(navigation_);
        row->setContentsMargins(0, 0, 0, 0);
        address_ = new QLabel;
        address_->setTextFormat(Qt::PlainText);
        address_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        address_->setTextInteractionFlags(Qt::TextSelectableByMouse);
        cpu_ = new QPushButton("CPU");
        hexView_ = new QPushButton(tr("Hexa"));
        connect(cpu_, &QPushButton::clicked, this, [this] { if (value_) emit ws_.codeRequested(*value_); });
        connect(hexView_, &QPushButton::clicked, this, [this] { if (value_) emit ws_.dataRequested(*value_); });
        row->addWidget(address_, 1);
        row->addWidget(cpu_);
        row->addWidget(hexView_);
        lay->addWidget(navigation_);
    }

    void remember()
    {
        if (!value_) return;
        const Entry entry{input_->text(), hex_->text(), bits(), base()};
        recent_.removeAll(entry);
        recent_.prepend(entry);
        if (recent_.size() > 30) recent_.removeLast();
        history_->setEnabled(true);
        input_->setFocus();
        input_->selectAll();
    }

    void fillHistory()
    {
        auto* menu = history_->menu();
        menu->clear();
        for (const auto& entry : recent_) {
            const auto formula = fontMetrics().elidedText(entry.text, Qt::ElideMiddle, 300).replace("&", "&&");
            const auto label = QStringLiteral("%1 · %2   %3 = %4").arg(base_->itemText(base_->findData(entry.base)))
                                   .arg(entry.width).arg(formula, entry.result);
            menu->addAction(label, this, [this, entry] {
                width_->setCurrentIndex(width_->findData(entry.width));
                base_->setCurrentIndex(base_->findData(entry.base));
                input_->setText(entry.text);
                input_->setFocus();
            });
        }
        menu->addSeparator();
        menu->addAction(tr("Effacer l'historique"), this, [this] {
            recent_.clear();
            history_->setEnabled(false);
        });
    }

    void fillRegisters()
    {
        auto* menu = registers_->menu();
        menu->clear();
        if (!ws_.stopped()) return;
        const auto regs = ws_.debugger()->registers(ws_.debugger()->currentThread());
        if (!regs) return;
        const auto map = cm::registerSymbols(*regs);
        QStringList names;
        for (const auto& [name, value] : map) names.append(QString::fromStdString(name));
        names.sort();
        for (const QString& name : names) {
            const auto text = name + "\t0x" + QString::number(map.at(name.toStdString()), 16).toUpper();
            menu->addAction(text, this, [this, name] { insert(name); });
        }
    }

    void updateFormat()
    {
        for (int i = 0; i < 16; ++i) digits_[i]->setEnabled(i < base());
        for (int i = 0; i < 64; ++i) bitButtons_[i]->setVisible(i < bits());
        for (auto* field : {static_cast<QWidget*>(floating_), floatLabel_, floatCopy_}) field->setVisible(bits() >= 32);
        for (int col = 0; col < 32; ++col) {
            const int pos = 1 + col + col / 4;
            bitGrid_->setColumnStretch(pos, 32 - col <= bits() ? 1 : 0);
            if (col && col % 4 == 0) bitGrid_->setColumnMinimumWidth(pos - 1, 32 - col < bits() ? 3 : 0);
        }
        evaluate();
    }

    void evaluate()
    {
        const QString text = input_->text().trimmed();
        std::string error;
        value_ = text.isEmpty() ? std::nullopt :
            cm::evaluateCalculation(ws_.isOpen() ? &ws_.process() : nullptr, text.toStdString(), bits(), base(), &error);
        error_->setText(QString::fromStdString(error));
        error_->setToolTip(error_->text());
        error_->setVisible(!error.empty());
        hex_->setVisible(error.empty());
        history_->setEnabled(!recent_.isEmpty());
        registers_->setEnabled(ws_.stopped());
        const uint64_t v = value_.value_or(0);
        const uint64_t sign = uint64_t{1} << (bits() - 1);
        hex_->setText(value_ ? "0x" + QString::number(v, 16).toUpper().rightJustified(bits() / 4, '0') : QString());
        decimal_->setText(value_ ? QString::number(v) : QString());
        signed_->setText(value_ ? QString::number(static_cast<int64_t>((v ^ sign) - sign)) : QString());
        octal_->setText(value_ ? QString::number(v, 8) : QString());
        QString fp;
        if (value_ && bits() == 32) fp = QString::number(std::bit_cast<float>(uint32_t(v)), 'g', 9);
        if (value_ && bits() == 64) fp = QString::number(std::bit_cast<double>(v), 'g', 17);
        floating_->setText(fp);
        for (int i = 0; i < bits(); ++i) {
            auto* bit = bitButtons_[i];
            const bool on = v & (uint64_t{1} << i);
            bit->setEnabled(value_ || text.isEmpty());
            bit->setChecked(on);
            bit->setText(on ? "1" : "0");
        }
        navigation_->setVisible(ws_.isOpen());
        const bool canNavigate = value_.has_value() && ws_.isOpen();
        cpu_->setEnabled(canNavigate);
        hexView_->setEnabled(canNavigate);
        QString address;
        if (canNavigate) {
            if (auto sym = ws_.symbols()->lookup(v))
                address = QString::fromStdString(sym->shortName) + (sym->offset ? QStringLiteral("+%1").arg(sym->offset, 0, 16).toUpper() : QString());
            else if (auto m = ws_.process().moduleAt(v))
                address = QString::fromStdString(m->name) + QStringLiteral("+%1").arg(v - m->base, 0, 16).toUpper();
            if (auto p = ws_.process().readPointer(v)) address += QStringLiteral("  → [%1]").arg(*p, 0, 16).toUpper();
        }
        address_->setText(address);
        address_->setToolTip(address);
    }

    struct Entry {
        QString text, result;
        int width, base;
        bool operator==(const Entry&) const = default;
    };
    Workspace& ws_;
    QComboBox *base_, *width_;
    QLineEdit* input_;
    QSpinBox* count_;
    QGridLayout* bitGrid_;
    QToolButton *registers_, *history_;
    QLabel *hex_, *decimal_, *signed_, *octal_, *floating_, *address_, *error_;
    QWidget *floatLabel_, *floatCopy_, *navigation_;
    QPushButton *cpu_, *hexView_;
    std::array<QPushButton*, 16> digits_{};
    std::array<QToolButton*, 64> bitButtons_{};
    std::optional<uint64_t> value_;
    QList<Entry> recent_;
};

} // namespace

class CalculatorPlugin : public QObject, public DollyDbgPlugin {
    Q_OBJECT
    Q_PLUGIN_METADATA(IID DollyDbgPlugin_iid)
    Q_INTERFACES(DollyDbgPlugin)

public:
    QString name() const override { return tr("Calculatrice"); }
    QString description() const override { return tr("Calculatrice de programmeur, opérations sur les bits et expressions d'adresse."); }
    void registerTools() override
    {
        tools::add({QStringLiteral("calculator"), name(), QStringLiteral("function"), tr("Greffons"),
                    [](Workspace& ws) { return new CalculatorTool(ws); }});
    }
};

#include "calculator.moc"
