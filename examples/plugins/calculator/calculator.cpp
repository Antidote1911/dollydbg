// Greffon d'exemple : calculatrice d'adresses. Évalue une expression (module+décalage, [pointeur]+10,
// symbole, Game::update…) et montre le résultat en hexadécimal, décimal signé et non signé, flottant,
// et ce qui se trouve à cette adresse. Boutons : montrer dans le CPU ou dans l'hexa.
//
// Construit avec Dollydebug par dollydebug_add_plugin() (CMakeLists.txt) ; placé dans build/plugins.
#include "dollydebugplugin.h"
#include "expression.hpp"
#include "process.hpp"
#include "symbols.hpp"
#include "workspace.h"

#include <QFontDatabase>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QObject>
#include <QPushButton>
#include <QVBoxLayout>

#include <cstring>

namespace {

class CalculatorTool : public QWidget {
public:
    explicit CalculatorTool(Workspace& ws) : ws_(ws)
    {
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(8, 8, 8, 8);
        input_ = new QLineEdit;
        input_->setPlaceholderText(QStringLiteral("Expression : chenille-neon+1433C5, [rsp+8], Game::update+10…"));
        lay->addWidget(input_);
        auto* form = new QFormLayout;
        const QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);
        for (auto [label, field] : {std::pair{"Hexa", &hex_}, std::pair{"Non signé", &udec_}, std::pair{"Signé", &sdec_},
                                    std::pair{"Flottant", &flt_}, std::pair{"Adresse", &where_}}) {
            *field = new QLabel;
            (*field)->setFont(mono);
            (*field)->setTextInteractionFlags(Qt::TextSelectableByMouse);
            form->addRow(QString::fromUtf8(label), *field);
        }
        lay->addLayout(form);
        auto* buttons = new QHBoxLayout;
        auto* cpu = new QPushButton(QStringLiteral("CPU"));
        auto* hex = new QPushButton(QStringLiteral("Hexa"));
        buttons->addStretch();
        buttons->addWidget(cpu);
        buttons->addWidget(hex);
        lay->addLayout(buttons);
        lay->addStretch();
        connect(input_, &QLineEdit::textChanged, this, [this] { evaluate(); });
        connect(cpu, &QPushButton::clicked, this, [this] {
            if (value_) emit ws_.codeRequested(*value_);
        });
        connect(hex, &QPushButton::clicked, this, [this] {
            if (value_) emit ws_.dataRequested(*value_);
        });
        connect(&ws_, &Workspace::processChanged, this, [this] { evaluate(); });
    }

private:
    void evaluate()
    {
        std::string err;
        const std::string text = input_->text().trimmed().toStdString();
        value_ = text.empty() ? std::nullopt : cm::evaluateAddress(ws_.isOpen() ? &ws_.process() : nullptr, text, &err);
        if (!value_) {
            for (QLabel* l : {hex_, udec_, sdec_, flt_}) l->clear();
            where_->setText(QString::fromStdString(err));
            return;
        }
        const uint64_t v = *value_;
        hex_->setText(QStringLiteral("0x%1").arg(v, 0, 16).toUpper().replace(QStringLiteral("0X"), QStringLiteral("0x")));
        udec_->setText(QString::number(v));
        sdec_->setText(QString::number(static_cast<int64_t>(v)));
        float f;
        const uint32_t lo = static_cast<uint32_t>(v);
        std::memcpy(&f, &lo, 4);
        double d;
        std::memcpy(&d, &v, 8);
        flt_->setText(QStringLiteral("%1f · %2").arg(f, 0, 'g', 9).arg(d, 0, 'g', 17));
        QString w;
        if (ws_.isOpen()) {
            if (auto sym = ws_.symbols()->lookup(v))
                w = QString::fromStdString(sym->shortName) + (sym->offset ? QStringLiteral("+%1").arg(sym->offset, 0, 16).toUpper() : QString());
            else if (auto m = ws_.process().moduleAt(v))
                w = QStringLiteral("%1+%2").arg(QString::fromStdString(m->name)).arg(v - m->base, 0, 16).toUpper();
            if (auto p = ws_.process().readPointer(v)) w += QStringLiteral("  → [%1]").arg(*p, 0, 16).toUpper();
        }
        where_->setText(w);
    }

    Workspace& ws_;
    QLineEdit* input_;
    QLabel *hex_ = nullptr, *udec_ = nullptr, *sdec_ = nullptr, *flt_ = nullptr, *where_ = nullptr;
    std::optional<uint64_t> value_;
};

} // namespace

class CalculatorPlugin : public QObject, public DollydebugPlugin {
    Q_OBJECT
    Q_PLUGIN_METADATA(IID DollydebugPlugin_iid)
    Q_INTERFACES(DollydebugPlugin)

public:
    QString name() const override { return QStringLiteral("Calculatrice"); }
    QString description() const override { return QStringLiteral("Évalue une expression d'adresse (exemple de greffon)."); }
    void registerTools() override
    {
        tools::add({QStringLiteral("calculator"), QStringLiteral("Calculatrice"), QStringLiteral("function"), QStringLiteral("Greffons"),
                    [](Workspace& ws) { return new CalculatorTool(ws); }});
    }
};

#include "calculator.moc"
