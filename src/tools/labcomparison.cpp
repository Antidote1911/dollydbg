// Deux appels rejoués dans des doubles du même arrêt. Le graphe ne conserve que les chemins.
#include "labtool.h"

#include "process.hpp"
#include "theme.h"
#include "workspace.h"

#include <QComboBox>
#include <QPixmap>
#include <QTableWidget>

#include <algorithm>
#include <memory>

using namespace cm;

LabTool::Job LabTool::compareCallsJob(CallSpec a, CallSpec b)
{
    if (a.function != b.function || a.abi != b.abi || a.stackOnly != b.stackOnly) {
        answer(tr("Convention d'appel différente"), tr("Rétablissez le passage des arguments utilisé pour A ou retirez A."), false);
        return {};
    }
    const auto scope = labquery::target(ws_, a.function);
    const int kind = callReturn_->currentData().toInt();
    return [this, a = std::move(a), b = std::move(b), scope, kind](Lab& lab, const LabProgress& progress) -> Answer {
        labquery::CallSetup left(lab, a.function, a.abi, a.outputSize), right(lab, b.function, b.abi, b.outputSize);
        for (size_t i = 0; i < std::max(a.args.size(), b.args.size()); ++i) {
            // Si le premier texte s'allonge, le suivant doit encore avoir la même adresse dans A et B.
            const auto space = [i](const CallSpec& call) { return i < call.args.size() ? call.args[i].inputSpace() : 0; };
            const size_t reserve = std::max(space(a), space(b));
            if ((i < a.args.size() && !left.append(a.args[i], reserve)) || (i < b.args.size() && !right.append(b.args[i], reserve)))
                return [this] { answer(tr("Arguments trop volumineux"), tr("Réduisez la taille des textes ou des blocs d'octets."), false); };
        }
        for (auto* run : {&left.run, &right.run}) {
            run->stepBegin = scope.start;
            run->stepEnd = scope.end;
            run->limits.traceMilliseconds = kCallSeconds * 1000;
            run->readResult = kind == AutoReturn ? 256 : 0;
            run->changes = true;
        }
        auto result = labCompareCalls(lab, std::move(left.run), std::move(right.run), progress);
        if (!result) return [this] { answer(tr("Comparaison impossible"), tr("Un des deux appels n'a pas pu être exécuté."), false); };
        for (auto* out : {&result->a, &result->b}) {
            std::erase_if(out->pages, [&](const LabPage& p) { return p.address >= lab.input() && p.address < lab.output() + Lab::kBuffer; });
            out->mapped.clear();
        }
        auto changes = labDifferences(result->a, result->b, 501);
        result->a.pages.clear();
        result->b.pages.clear();
        return [this, a, b, kind, result = std::make_shared<LabCallComparison>(std::move(*result)), changes = std::move(changes)] {
            if (!reference_) return;
            showCallComparison(a, b, kind, *result, changes);
            ws_.setLabPaths(std::make_shared<LabPaths>(std::move(result->paths)));
        };
    };
}

void LabTool::showCallComparison(const CallSpec& a, const CallSpec& b, int kind, const LabCallComparison& c,
                                 const std::vector<LabDifference>& differences)
{
    const auto hex = [](uint64_t value) { return QStringLiteral("0x") + QString::number(value, 16).toUpper(); };
    const QString dash = QStringLiteral("—");
    setColumns({tr("Quoi"), tr("Où"), tr("Appel A"), tr("Appel B")});
    for (int col = 2; col <= 3; ++col) {
        QPixmap mark(9, 9);
        mark.fill(col == 2 ? theme::code::Call : theme::Accent);
        table_->horizontalHeaderItem(col)->setIcon(QIcon(mark));
    }
    const auto result = [&](const LabOutcome& out) -> QString {
        if (out.end != LabEnd::Returned) return describe(out);
        if (kind == VoidReturn) return QStringLiteral("void");
        if (kind == IntReturn) return QString::number(int32_t(out.result));
        if (const auto text = returnedText(out.resultMemory); !text.isEmpty()) return text;
        return QStringLiteral("%1 (%2)").arg(out.result).arg(hex(out.result));
    };
    const auto stop = [](const LabOutcome& out) { return out.end == LabEnd::Returned ? 0 : out.pc; };
    addRow({tr("Retour"), {}, result(c.a), result(c.b)}, {0, 0, stop(c.a), stop(c.b)});
    if (c.effectAt) {
        const QString what = c.effectRegister < 0 ? tr("Mémoire") : c.effectRegister == 16 ? tr("Drapeaux") : labquery::registerName(ws_, c.effectRegister);
        addRow({tr("Premier écart (%1)").arg(what), place(c.effectAt), hex(c.effectA), hex(c.effectB)},
               {c.effectAt, c.effectAt, c.effectAt, c.effectAt}, theme::Accent);
    }
    if (c.branchAt)
        addRow({tr("Premier saut différent"), place(c.branchAt), place(c.goesA), place(c.goesB)},
               {c.branchAt, c.branchAt, c.goesA, c.goesB}, theme::Accent);
    addRow({tr("Instructions suivies"), {}, QString::number(c.paths.steps[0]), QString::number(c.paths.steps[1])}, {});

    bool cut = c.a.pagesCut || c.b.pagesCut;
    size_t indexA = 0, indexB = 0;
    for (size_t i = 0; i < std::max(a.args.size(), b.args.size()); ++i) {
        const auto name = tr("Argument %1").arg(i + 1);
        const auto av = a.values.value(i, dash), bv = b.values.value(i, dash);
        if (av != bv) addRow({tr("Entrée"), name, av, bv}, {});
        struct Buffer {
            const std::vector<uint8_t>* data = nullptr;
            QString count;
        };
        auto buffer = [&](const CallSpec& call, const LabOutcome& out, size_t& index) -> Buffer {
            if (i >= call.args.size() || call.args[i].kind == labquery::CallArgument::Number) return {nullptr, dash};
            const auto& arg = call.args[i];
            const bool output = arg.kind == labquery::CallArgument::Output;
            const size_t size = output ? call.outputSize : arg.bytes.size();
            const auto k = index++;
            if (k >= out.memory.size() || out.memory[k].size() != size) return {nullptr, tr("Illisible")};
            const auto& bytes = out.memory[k];
            size_t changed = 0;
            for (size_t j = 0; j < bytes.size(); ++j)
                if (bytes[j] != (output ? 0 : arg.bytes[j])) ++changed;
            return {&bytes, QString::number(changed)};
        };
        const auto x = buffer(a, c.a, indexA), y = buffer(b, c.b, indexB);
        if (x.count == dash && y.count == dash) continue;
        addRow({tr("Octets modifiés"), name, x.count, y.count}, {});
        // Un texte court et lisible doit tenir dans les deux colonnes, même dans une page étroite.
        auto asText = [i](const CallSpec& call, const Buffer& buf) -> QString {
            if (!buf.data || !call.text[i] || buf.data->size() > 80) return {};
            auto bytes = *buf.data;
            bytes.push_back(0);
            const QString text = returnedText(bytes);
            if (size_t(text.toUtf8().size()) != buf.data->size() || text.contains('\n') || text.contains('\r')) return {};
            return QLatin1Char('"') + text + QLatin1Char('"');
        };
        const auto textA = asText(a, x), textB = asText(b, y);
        if (!textA.isEmpty() && !textB.isEmpty()) {
            addRow({tr("Après l'appel"), name, textA, textB}, {});
            continue;
        }
        auto slice = [&](const Buffer& buf, size_t pos) -> QString {
            if (!buf.data || pos >= buf.data->size()) return dash;
            return bytesText({buf.data->begin() + pos, buf.data->begin() + std::min(pos + 16, buf.data->size())});
        };
        const size_t size = std::max(x.data ? x.data->size() : 0, y.data ? y.data->size() : 0);
        for (size_t pos = 0; pos < size; pos += 16) {
            if (table_->rowCount() >= 500) { cut = true; break; }
            const size_t end = std::min(pos + 16, size);
            if (pos && x.data && y.data && end <= std::min(x.data->size(), y.data->size()) &&
                std::equal(x.data->begin() + pos, x.data->begin() + end, y.data->begin() + pos)) continue;
            addRow({tr("Après l'appel"), pos ? name + QStringLiteral("+") + hex(pos) : name, slice(x, pos), slice(y, pos)}, {});
        }
    }
    if (c.a.pc && c.b.pc) {
        for (int f = 0; f < (ws_.process().is64Bit() ? 16 : 8); ++f)
            if (c.a.registers[f] != c.b.registers[f])
                addRow({tr("Registre final"), labquery::registerName(ws_, f), hex(c.a.registers[f]), hex(c.b.registers[f])}, {});
    }
    showMemoryChanges(differences, cut);
    table_->resizeColumnsToContents();
    for (int col = 2; col <= 3; ++col) {
        table_->setColumnWidth(col, std::min(400, table_->columnWidth(col)));
        for (int row = 0; row < table_->rowCount(); ++row) {
            auto* item = table_->item(row, col);
            if (item->toolTip().isEmpty()) item->setToolTip(QStringLiteral("<pre>%1</pre>").arg(item->text().toHtmlEscaped()));
        }
    }
    QString detail;
    if (c.paths.truncated) detail = tr("Trace partielle. Seules les instructions observées sont indiquées.");
    if (cut) detail += QStringLiteral(" ") + tr("Le relevé de mémoire est incomplet.");
    const auto verdict = c.branchAt ? tr("Les chemins divergent à %1").arg(place(c.branchAt))
                         : c.paths.truncated ? tr("Comparaison partielle") : tr("Même chemin dans la fonction");
    answer(verdict, detail.trimmed(), !c.paths.truncated);
}
