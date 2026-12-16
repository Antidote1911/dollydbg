#include "valuepreview.h"

#include "analysis.hpp"
#include "disasm.hpp"
#include "process.hpp"
#include "style.h"
#include "symbols.hpp"
#include "theme.h"
#include "types.hpp"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QHelpEvent>
#include <QTableWidget>
#include <QToolTip>

#include <cstring>
#include <set>
#include <vector>

using namespace cm;

namespace {
constexpr int kMaxSteps = 4;

QString tr(const char* text) { return QCoreApplication::translate("valuepreview", text); }

std::optional<uint64_t> pointerAt(const Process& proc, uint64_t address, bool is64)
{
    uint64_t v = 0;
    const size_t size = is64 ? 8 : 4;
    if (!proc.readExact(address, &v, size)) return std::nullopt;
    return v;
}

bool readable(const Process& proc, uint64_t address)
{
    uint8_t b;
    return address >= 0x10000 && proc.read(address, &b, 1) == 1;
}

bool isCode(const Process& proc, uint64_t address)
{
    // Une vue interroge des dizaines d'adresses de suite : la carte, longue à lire, sert pour toutes.
    static QElapsedTimer age;
    static const Process* of = nullptr;
    static std::vector<MemoryRegion> regions;
    if (of != &proc || !age.isValid() || age.elapsed() > 100) {
        regions = proc.regions();
        of = &proc;
        age.start();
    }
    for (const auto& r : regions)
        if (address >= r.base && address < r.end()) return r.executable;
    return false;
}

QString hexa(uint64_t v) { return QString::fromStdString(hexAddress(v)); }
} // namespace

QString describeChain(const Process& proc, SymbolTable* symbols, const AnalysisLookup& analysis, uint64_t value, bool is64)
{
    QString out = describeValue(proc, symbols, analysis, value);
    if (out.startsWith(QLatin1Char('"')) || !readable(proc, value) || isCode(proc, value)) return out;
    std::set<uint64_t> seen{value};
    uint64_t at = value;
    for (int step = 0; step < kMaxSteps; ++step) {
        const auto next = pointerAt(proc, at, is64);
        if (!next) break;
        if (!readable(proc, *next)) {
            // Le pointeur ne mène qu'à un nombre : utile seulement si rien d'autre n'est affiché.
            if (out.isEmpty() && *next) out = QStringLiteral("→ 0x%1").arg(QString::number(*next, 16).toUpper());
            break;
        }
        const QString name = describeValue(proc, symbols, analysis, *next);
        out += (out.isEmpty() ? QStringLiteral("→ ") : QStringLiteral(" → ")) + (name.isEmpty() ? hexa(*next) : name);
        if (name.startsWith(QLatin1Char('"')) || !seen.insert(*next).second || isCode(proc, *next)) break;
        at = *next;
    }
    return out;
}

QString previewAddress(const Process& proc, SymbolTable* symbols, const AnalysisLookup& analysis, uint64_t address, bool is64)
{
    if (!readable(proc, address)) return {};
    const QString dim = theme::surfaces().TextDim.name();
    QString name = describeValue(proc, symbols, analysis, address);
    if (name.startsWith(QLatin1Char('"'))) name.clear(); // la chaîne est donnée plus bas
    QString head = QStringLiteral("<b>%1</b>").arg((name.isEmpty() ? hexa(address) : name).toHtmlEscaped());
    if (!name.isEmpty()) head += QStringLiteral(" <span style='color:%1'>%2</span>").arg(dim, hexa(address));
    QStringList lines;
    if (isCode(proc, address)) {
        for (const Instruction& ins : disassemble(proc, address, 10)) {
            QString text = QString::fromStdString(ins.mnemonic).leftJustified(8) + QString::fromStdString(ins.operands);
            if (ins.target && (ins.isCall || ins.isJump)) {
                const QString to = describeValue(proc, symbols, analysis, *ins.target);
                if (!to.isEmpty()) text = QString::fromStdString(ins.mnemonic).leftJustified(8) + to;
            }
            lines << text.toHtmlEscaped();
            if (ins.isRet) break;
        }
    } else {
        uint8_t bytes[32] = {};
        const size_t got = proc.read(address, bytes, sizeof bytes);
        for (size_t row = 0; row < got; row += 16) {
            QString h, t;
            for (size_t i = row; i < std::min(got, row + 16); ++i) {
                h += QStringLiteral("%1 ").arg(bytes[i], 2, 16, QLatin1Char('0')).toUpper();
                t += bytes[i] >= 0x20 && bytes[i] < 0x7F ? QChar(QLatin1Char(char(bytes[i]))) : QChar(u'·');
            }
            lines << h.leftJustified(49).toHtmlEscaped() + t.toHtmlEscaped();
        }
        lines << QString();
        auto row = [&](const QString& label, const QString& value) {
            lines << QStringLiteral("<span style='color:%1'>%2</span>%3").arg(dim, label.leftJustified(10).toHtmlEscaped(), value.toHtmlEscaped());
        };
        if (got >= 4) {
            int32_t i;
            float f;
            std::memcpy(&i, bytes, 4);
            std::memcpy(&f, bytes, 4);
            row(QStringLiteral("int32"), QString::number(i));
            row(QStringLiteral("float"), QString::fromStdString(formatFloat(f)));
        }
        const QString chain = describeChain(proc, symbols, analysis, address, is64);
        if (chain.contains(QChar(u'→'))) row(tr("pointeur"), chain.mid(chain.indexOf(QChar(u'→'))));
        if (const QString text = describeValue(proc, nullptr, {}, address); text.startsWith(QLatin1Char('"'))) row(tr("texte"), text);
    }
    return QStringLiteral("%1<pre style='font-family:\"%2\"; margin:4px 0 0 0'>%3</pre>")
        .arg(head, theme::monospaceFont().family(), lines.join(QLatin1Char('\n')));
}

namespace {
class PreviewFilter : public QObject {
public:
    PreviewFilter(QTableWidget* table, std::function<std::optional<uint64_t>(int, int)> valueAt, std::function<QString(uint64_t)> preview)
        : QObject(table), table_(table), valueAt_(std::move(valueAt)), preview_(std::move(preview))
    {
        table->viewport()->installEventFilter(this);
    }

protected:
    bool eventFilter(QObject* watched, QEvent* event) override
    {
        if (event->type() == QEvent::ToolTip) {
            const auto* help = static_cast<QHelpEvent*>(event);
            if (const QModelIndex at = table_->indexAt(help->pos()); at.isValid())
                if (const auto value = valueAt_(at.row(), at.column()))
                    if (QString text = preview_(*value); !text.isEmpty()) {
                        if (const QString own = at.data(Qt::ToolTipRole).toString(); !own.isEmpty()) text += own.toHtmlEscaped();
                        QToolTip::showText(help->globalPos(), text, table_->viewport());
                        return true;
                    }
        }
        return QObject::eventFilter(watched, event);
    }

private:
    QTableWidget* table_;
    std::function<std::optional<uint64_t>(int, int)> valueAt_;
    std::function<QString(uint64_t)> preview_;
};
} // namespace

void installPreview(QTableWidget* table, std::function<std::optional<uint64_t>(int, int)> valueAt, std::function<QString(uint64_t)> preview)
{
    new PreviewFilter(table, std::move(valueAt), std::move(preview));
}
