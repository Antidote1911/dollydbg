#include "debugtools.h"

#include "callstack.hpp"
#include "cheattable.h"
#include "debugger.hpp"
#include "debuggerpanels.h"
#include "framevariables.h"
#include "patchexportdialog.h"
#include "process.hpp"
#include "theme.h"
#include "types.hpp"
#include "workspace.h"

#include <QAction>
#include <algorithm>
#include <cstdint>
#include <functional>
#include <QCheckBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QSettings>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

using namespace cm;

namespace {
// Fonction (symbole ou trouvée par l'analyse) ou module+décalage, comme dans le CPU.
QString codeName(Workspace& ws, uint64_t address)
{
    return describeValue(ws.process(), ws.symbols(), [&ws](uint64_t a) { return ws.analysis(a); }, address);
}

QTableWidget* makeTable(const QStringList& headers)
{
    auto* t = new QTableWidget(0, headers.size());
    t->setHorizontalHeaderLabels(headers);
    t->verticalHeader()->hide();
    t->setWordWrap(false); // sinon un nom trop long disparaît en entier
    t->verticalHeader()->setDefaultSectionSize(20);
    t->horizontalHeader()->setStretchLastSection(true);
    t->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    t->setSelectionBehavior(QAbstractItemView::SelectRows);
    t->setEditTriggers(QAbstractItemView::NoEditTriggers);
    t->setAlternatingRowColors(true);
    return t;
}
QWidget* strip(QHBoxLayout*& l)
{
    auto* w = new QWidget;
    w->setObjectName("ToolBarStrip");
    w->setAttribute(Qt::WA_StyledBackground);
    l = new QHBoxLayout(w);
    l->setContentsMargins(8, 4, 6, 4);
    l->setSpacing(6);
    return w;
}

QTableWidgetItem* item(const QString& text, const QColor& color = {})
{
    auto* i = new QTableWidgetItem(text);
    i->setFont(theme::monospaceFont());
    if (color.isValid()) i->setForeground(color);
    return i;
}

QString hexText(const QByteArray& b) { return QString::fromLatin1(b.toHex(' ').toUpper()); }

// Fichier d'export : JSON (réutilisable) ou CSV (tableur), selon le filtre choisi si le nom n'a pas d'extension.
QString exportPath(QWidget* parent, const QString& title, const QString& baseName)
{
    QString filter;
    QString path = QFileDialog::getSaveFileName(parent, title, QSettings().value("export/lastDir").toString() + QLatin1Char('/') + baseName,
                                                QStringLiteral("JSON (*.json);;CSV (*.csv)"), &filter);
    if (path.isEmpty()) return {};
    if (QFileInfo(path).suffix().isEmpty()) path += filter.contains(QLatin1String("csv")) ? QStringLiteral(".csv") : QStringLiteral(".json");
    QSettings().setValue("export/lastDir", QFileInfo(path).absolutePath());
    return path;
}

// Fichier à importer (export JSON ou CSV de DollyDbg), dans le dossier des exports.
QString importPath(QWidget* parent, const QString& title)
{
    const QString path = QFileDialog::getOpenFileName(parent, title, QSettings().value("export/lastDir").toString(),
                                                      QObject::tr("Export DollyDbg (*.json *.csv);;JSON (*.json);;CSV (*.csv)"));
    if (!path.isEmpty()) QSettings().setValue("export/lastDir", QFileInfo(path).absolutePath());
    return path;
}

// Résultat d'un import : erreur, ou nombre d'entrées ajoutées au journal.
void reportImport(Workspace& ws, QWidget* parent, const QString& title, int added, const QString& error, const QString& done)
{
    if (added < 0) QMessageBox::warning(parent, title, error);
    else if (added == 0) QMessageBox::information(parent, title, QObject::tr("Rien à importer : entrées déjà présentes ou invalides."));
    else ws.log(done);
}

QString exportBaseName(Workspace& ws, const QString& what)
{
    const QString program = QFileInfo(QString::fromStdString(ws.process().name())).completeBaseName();
    return program.isEmpty() ? what : program + QLatin1Char('-') + what;
}

// Panneau qui ne se recalcule que lorsqu'il est visible (calcul coûteux à chaque arrêt).
class LazyPanel : public QWidget {
public:
    std::function<void()> fill;
    bool dirty = true;
    void invalidate()
    {
        dirty = true;
        if (isVisible()) refresh();
    }
    void refresh()
    {
        dirty = false;
        if (fill) fill();
    }

protected:
    void showEvent(QShowEvent* e) override
    {
        QWidget::showEvent(e);
        if (dirty) QTimer::singleShot(0, this, [this] { refresh(); });
    }
};
} // namespace

QWidget* createRegistersTool(Workspace& ws)
{
    auto* p = new RegistersPanel(ws.process(), ws.symbols());
    p->setSession(ws.debugger());
    p->setAnalysisLookup([&ws](uint64_t a) { return ws.analysis(a); });
    QObject::connect(&ws, &Workspace::analysisFinished, p, &RegistersPanel::refreshNames);
    QObject::connect(&ws, &Workspace::labelsChanged, p, &RegistersPanel::refreshNames);
    QObject::connect(p, &RegistersPanel::showDisassembly, &ws, &Workspace::codeRequested);
    QObject::connect(p, &RegistersPanel::showHex, &ws, &Workspace::dataRequested);
    QObject::connect(p, &RegistersPanel::labBytes, &ws, [&ws](uint64_t a) { emit ws.labBytesRequested(a, 16); });
    QObject::connect(p, &RegistersPanel::labChange, &ws, [&ws](const QString& name, uint64_t v) { emit ws.labChangeRequested(name, 0, v); });
    // Changement de thread ou de registre : tout ce qui dépend de l'état est relu.
    QObject::connect(p, &RegistersPanel::threadChanged, &ws, &Workspace::refreshStopState);
    QObject::connect(p, &RegistersPanel::registersChanged, &ws, &Workspace::refreshStopState);
    QObject::connect(&ws, &Workspace::stopStateChanged, p, [p, &ws](bool newStop) {
        if (ws.stopped()) p->refresh(newStop);
        else p->clear();
    });
    QObject::connect(&ws, &Workspace::debugStateChanged, p, [p, &ws] {
        if (!ws.stopped()) p->clear();
    });
    return p;
}

QWidget* createStackTool(Workspace& ws)
{
    auto* p = new StackPanel(ws.process(), ws.symbols());
    p->setAnalysisLookup([&ws](uint64_t a) { return ws.analysis(a); });
    QObject::connect(p, &StackPanel::showDisassembly, &ws, &Workspace::codeRequested);
    QObject::connect(p, &StackPanel::showHex, &ws, &Workspace::dataRequested);
    auto show = [p, &ws] {
        if (ws.stopped())
            if (auto r = ws.debugger()->registers(ws.debugger()->currentThread())) {
                const auto stop = ws.debugger()->lastStop();
                p->showStack(r->rsp, registersAre64(ws.process(), *r), stop ? stop->sequence : 0);
                return;
            }
        p->clear();
    };
    QObject::connect(&ws, &Workspace::stopStateChanged, p, show);
    QObject::connect(&ws, &Workspace::analysisFinished, p, show); // noms des fonctions trouvées
    QObject::connect(&ws, &Workspace::labelsChanged, p, show);
    QObject::connect(&ws, &Workspace::debugStateChanged, p, [p, &ws] {
        if (!ws.stopped()) p->clear();
    });
    return p;
}

QWidget* createBreakpointsTool(Workspace& ws)
{
    auto* p = new BreakpointsPanel(ws.process(), ws.symbols());
    p->setAnalysisLookup([&ws](uint64_t a) { return ws.analysis(a); });
    QObject::connect(&ws, &Workspace::analysisFinished, p, &BreakpointsPanel::refresh); // noms des fonctions trouvées
    QObject::connect(&ws, &Workspace::labelsChanged, p, &BreakpointsPanel::refresh);
    p->setSession(ws.debugger());
    QObject::connect(p, &BreakpointsPanel::showDisassembly, &ws, &Workspace::codeRequested);
    QObject::connect(p, &BreakpointsPanel::showHex, &ws, &Workspace::dataRequested);
    QObject::connect(p, &BreakpointsPanel::changed, &ws, [&ws] { emit ws.breakpointsChanged(); });
    QObject::connect(p, &BreakpointsPanel::exportRequested, p, [p, &ws] {
        const QString path = exportPath(p, QObject::tr("Exporter les points d'arrêt"), exportBaseName(ws, QStringLiteral("breakpoints")));
        QString err;
        if (!path.isEmpty() && !ws.exportBreakpoints(path, &err)) QMessageBox::warning(p, QObject::tr("Exporter les points d'arrêt"), err);
    });
    QObject::connect(p, &BreakpointsPanel::importRequested, p, [p, &ws] {
        const QString title = QObject::tr("Importer des points d'arrêt");
        const QString path = importPath(p, title);
        if (path.isEmpty()) return;
        QString err;
        const int n = ws.importBreakpoints(path, &err);
        reportImport(ws, p, title, n, err,
                     ws.attached() ? QObject::tr("%n point(s) d'arrêt importé(s).", nullptr, n)
                                   : QObject::tr("%n point(s) d'arrêt importé(s) : posés à l'attachement du débogueur.", nullptr, n));
    });
    QObject::connect(&ws, &Workspace::breakpointsChanged, p, &BreakpointsPanel::refresh);
    QObject::connect(&ws, &Workspace::debugEvent, p, &BreakpointsPanel::refresh);
    QObject::connect(&ws, &Workspace::debugStateChanged, p, &BreakpointsPanel::refresh);
    // Compteurs de passages.
    auto* t = new QTimer(p);
    QObject::connect(t, &QTimer::timeout, p, [p, &ws] {
        if (ws.attached() && p->isVisible()) p->refresh();
    });
    t->start(700);
    return p;
}

QWidget* createThreadsTool(Workspace& ws)
{
    auto* t = makeTable({QObject::tr("Thread"), QObject::tr("rip"), QObject::tr("Fonction")});
    t->horizontalHeader()->resizeSection(0, 90);
    t->horizontalHeader()->resizeSection(1, 160);
    auto fill = [t, &ws] {
        t->setRowCount(0);
        if (!ws.stopped()) return;
        auto* dbg = ws.debugger();
        const uint32_t cur = dbg->currentThread();
        for (uint32_t tid : dbg->threads()) {
            const int row = t->rowCount();
            t->insertRow(row);
            auto* id = item(QString::number(tid) + (tid == cur ? QStringLiteral("  ●") : QString()));
            id->setData(Qt::UserRole, tid);
            t->setItem(row, 0, id);
            if (auto r = dbg->registers(tid)) {
                t->setItem(row, 1, item(QString::fromStdString(hexAddress(r->rip)), theme::code::Address));
                t->setItem(row, 2, item(codeName(ws, r->rip)));
            }
        }
    };
    QObject::connect(&ws, &Workspace::stopStateChanged, t, fill);
    QObject::connect(&ws, &Workspace::debugStateChanged, t, fill);
    QObject::connect(&ws, &Workspace::analysisFinished, t, fill);
    QObject::connect(&ws, &Workspace::labelsChanged, t, fill);
    // Double-clic : ce thread devient le thread courant (registres, pile, désassembleur suivent).
    QObject::connect(t, &QTableWidget::cellDoubleClicked, t, [t, &ws](int row, int) {
        if (!ws.stopped()) return;
        const uint32_t tid = t->item(row, 0)->data(Qt::UserRole).toUInt();
        ws.debugger()->setCurrentThread(tid);
        ws.refreshStopState();
    });
    return t;
}

// ====================================================================== pile d'appels

QWidget* createCallStackTool(Workspace& ws)
{
    auto* w = new LazyPanel;
    auto* lay = new QVBoxLayout(w);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    QHBoxLayout* bar = nullptr;
    lay->addWidget(strip(bar));
    auto* info = new QLabel;
    auto* all = new QCheckBox(QObject::tr("Cadres probables"));
    all->setToolTip(QObject::tr("Affiche aussi les adresses de retour non vérifiées : appels indirects, ou restes "
                                "d'anciens appels encore présents dans la pile (en gris)."));
    all->setChecked(true);
    bar->addWidget(info, 1);
    bar->addWidget(all);
    auto* t = makeTable({QObject::tr("#"), QObject::tr("Adresse"), QObject::tr("Fonction"), QObject::tr("Appelée depuis"),
                         QObject::tr("Pile")});
    t->horizontalHeader()->resizeSection(0, 36);
    t->horizontalHeader()->resizeSection(1, 150);
    t->horizontalHeader()->resizeSection(2, 260);
    t->horizontalHeader()->resizeSection(3, 200);
    lay->addWidget(t, 1);

    w->fill = [w, t, info, all, &ws] {
        t->setRowCount(0);
        if (!ws.stopped()) {
            info->setText(ws.attached() ? QObject::tr("Programme en cours d'exécution.") : QObject::tr("Débogueur non attaché."));
            return;
        }
        auto* dbg = ws.debugger();
        auto r = dbg->registers(dbg->currentThread());
        if (!r) return;
        const auto frames = callStack(ws.process(), ws.symbols(), *r);
        int shown = 0, confirmed = 0;
        for (size_t i = 0; i < frames.size(); ++i) {
            const CallFrame& f = frames[i];
            confirmed += f.confirmed;
            if (!f.confirmed && !all->isChecked()) continue;
            const QColor c = f.confirmed ? QColor() : theme::surfaces().TextDim;
            const int row = t->rowCount();
            t->insertRow(row);
            auto* num = item(QString::number(i), c);
            num->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(f.address));
            num->setData(Qt::UserRole + 1, QVariant::fromValue<qulonglong>(f.stackSlot));
            t->setItem(row, 0, num);
            t->setItem(row, 1, item(QString::fromStdString(hexAddress(f.address)), f.confirmed ? theme::code::Address : c));
            t->setItem(row, 2, item(codeName(ws, f.address), c));
            t->setItem(row, 3, item(f.callSite ? codeName(ws, f.callSite) : QString(), c));
            t->setItem(row, 4, item(f.stackSlot          ? QString::fromStdString(hexAddress(f.stackSlot))
                                    : f.wow64Transition ? QObject::tr("(code 32 bits, avant le passage en 64 bits)")
                                                        : QObject::tr("(rip)"),
                                    f.wow64Transition ? theme::code::Call : c));
            ++shown;
        }
        info->setText(QObject::tr("Thread %1 : %2 cadre(s) confirmé(s), %3 probable(s).")
                          .arg(dbg->currentThread())
                          .arg(confirmed)
                          .arg(static_cast<int>(frames.size()) - confirmed));
        (void)shown;
        (void)w;
    };
    QObject::connect(&ws, &Workspace::stopStateChanged, w, [w] { w->invalidate(); });
    QObject::connect(&ws, &Workspace::debugStateChanged, w, [w] { w->invalidate(); });
    QObject::connect(&ws, &Workspace::labelsChanged, w, [w] { w->invalidate(); });
    QObject::connect(&ws, &Workspace::analysisFinished, w, [w] { w->invalidate(); });
    QObject::connect(all, &QCheckBox::toggled, w, [w] { w->refresh(); });
    QObject::connect(t, &QTableWidget::cellDoubleClicked, w, [t, &ws](int row, int col) {
        auto* i = t->item(row, 0);
        if (!i) return;
        if (col == 4 && i->data(Qt::UserRole + 1).toULongLong()) emit ws.dataRequested(i->data(Qt::UserRole + 1).toULongLong());
        else emit ws.codeRequested(i->data(Qt::UserRole).toULongLong());
    });
    return w;
}

// ====================================================================== variables locales

QWidget* createLocalsTool(Workspace& ws)
{
    auto* w = new LazyPanel;
    auto* lay = new QVBoxLayout(w);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    QHBoxLayout* bar = nullptr;
    lay->addWidget(strip(bar));
    auto* info = new QLabel;
    info->setWordWrap(true);
    bar->addWidget(info, 1);
    auto* tree = new QTreeWidget;
    tree->setAccessibleName(QObject::tr("Variables locales"));
    tree->setColumnCount(3);
    tree->setHeaderLabels({QObject::tr("Nom"), QObject::tr("Type"), QObject::tr("Valeur")});
    tree->header()->resizeSection(0, 180);
    tree->header()->resizeSection(1, 140);
    tree->setAlternatingRowColors(true);
    tree->setUniformRowHeights(true);
    tree->setAccessibleName(QObject::tr("Variables locales"));
    lay->addWidget(tree, 1);
    // Valeurs du dernier arrêt (« cadre:fonction:nom ») : celles qui ont changé depuis sont en rouge.
    auto previous = std::make_shared<QHash<QString, QString>>();

    w->fill = [tree, info, previous, &ws] {
        tree->clear();
        if (!ws.stopped()) {
            info->setText(ws.attached() ? QObject::tr("Programme en cours d'exécution.") : QObject::tr("Débogueur non attaché."));
            return;
        }
        auto* dbg = ws.debugger();
        auto r = dbg->registers(dbg->currentThread());
        if (!r) return;
        const auto frames = callStack(ws.process(), ws.symbols(), *r);
        const auto list = readFrameVariables(ws.process(), ws.sources(), frames, *r, dbg->xmm(dbg->currentThread()), 8);
        if (list.empty()) {
            info->setText(SourceLines::available() ? QObject::tr("Aucune variable : pas d'informations de débogage (DWARF ou PDB) pour ces fonctions.")
                                                   : QObject::tr("DollyDbg a été compilé sans la lecture DWARF."));
            previous->clear();
            return;
        }
        QHash<QString, QString> now;
        int count = 0;
        for (const FrameVariableValues& f : list) {
            auto* top = new QTreeWidgetItem(tree, {QStringLiteral("#%1  %2").arg(f.frame).arg(f.function)});
            top->setFirstColumnSpanned(true);
            top->setData(0, Qt::UserRole, QVariant::fromValue<qulonglong>(frames[f.frame].address));
            QFont bold = top->font(0);
            bold.setBold(true);
            top->setFont(0, bold);
            for (const VariableValue& v : f.variables) {
                QString value;
                QColor color;
                switch (v.state) {
                case VariableValue::State::Value: value = v.value; break;
                case VariableValue::State::Unavailable:
                    value = QObject::tr("(indisponible ici)");
                    color = theme::surfaces().TextDim;
                    break;
                case VariableValue::State::Opaque:
                    value = QObject::tr("(%n octet(s) en %1)", nullptr, int(v.var.size)).arg(QString::fromStdString(hexAddress(*v.address)));
                    color = theme::surfaces().TextDim;
                    break;
                case VariableValue::State::LargeArray:
                    value = QObject::tr("(%n élément(s) en %1)", nullptr, int(v.var.count)).arg(QString::fromStdString(hexAddress(*v.address)));
                    color = theme::surfaces().TextDim;
                    break;
                }
                const QString name = QString::fromStdString(v.var.name);
                const QString key = QStringLiteral("%1:%2:%3").arg(f.frame).arg(f.function, name);
                now.insert(key, value);
                if (!color.isValid() && previous->contains(key) && previous->value(key) != value) color = theme::code::Changed;
                auto* it = new QTreeWidgetItem(top, {name, QString::fromStdString(v.var.type), value});
                if (v.var.parameter) it->setToolTip(0, QObject::tr("Argument"));
                if (v.var.parameter) it->setForeground(0, theme::code::Call);
                if (color.isValid()) it->setForeground(2, color);
                if (v.address) {
                    it->setData(0, Qt::UserRole, QVariant::fromValue<qulonglong>(*v.address));
                    it->setData(0, Qt::UserRole + 2, int(std::min<uint64_t>(v.var.size, 1024)));
                    it->setData(0, Qt::UserRole + 1, true); // donnée : double-clic vers l'hexa
                    it->setToolTip(2, QObject::tr("En %1 — double-clic : afficher en mémoire").arg(QString::fromStdString(hexAddress(*v.address))));
                }
                ++count;
            }
        }
        tree->expandAll();
        *previous = std::move(now);
        info->setText(QObject::tr("Thread %1 : %n variable(s)", nullptr, count).arg(dbg->currentThread()) +
                      QObject::tr(" — arguments en bleu, valeurs changées depuis l'arrêt précédent en rouge."));
    };
    QObject::connect(&ws, &Workspace::stopStateChanged, w, [w] { w->invalidate(); });
    QObject::connect(&ws, &Workspace::debugStateChanged, w, [w] { w->invalidate(); });
    QObject::connect(tree, &QTreeWidget::itemDoubleClicked, w, [&ws](QTreeWidgetItem* it, int) {
        const auto a = it->data(0, Qt::UserRole).toULongLong();
        if (!a) return;
        if (it->data(0, Qt::UserRole + 1).toBool()) emit ws.dataRequested(a);
        else emit ws.codeRequested(a);
    });
    tree->setContextMenuPolicy(Qt::CustomContextMenu);
    QObject::connect(tree, &QWidget::customContextMenuRequested, w, [tree, &ws](const QPoint& pos) {
        const auto* it = tree->itemAt(pos);
        if (!it || !it->parent()) return;
        const QString name = it->text(0);
        QMenu m(tree);
        m.addAction(QObject::tr("Surveiller %1").arg(name), tree, [name, &ws] {
            ws.addWatch(name);
            emit ws.toolRequested(QStringLiteral("watches"));
        });
        // Variable rangée en mémoire : l'envoyer au Labo.
        const uint64_t a = it->data(0, Qt::UserRole).toULongLong();
        const int size = it->data(0, Qt::UserRole + 2).toInt();
        if (a && size) {
            if (size == 1 || size == 2 || size == 4 || size == 8)
                m.addAction(theme::icon("lab"), QObject::tr("Essayer une autre valeur dans le Labo"), tree, [a, size, &ws] {
                    uint64_t v = 0;
                    ws.process().read(a, &v, size_t(size));
                    emit ws.labChangeRequested(QString::fromStdString(hexAddress(a)), size, v);
                });
            m.addAction(theme::icon("lab"), QObject::tr("Étudier ces octets dans le Labo"), tree, [a, size, &ws] { emit ws.labBytesRequested(a, size); });
        }
        m.exec(tree->viewport()->mapToGlobal(pos));
    });
    return w;
}

// ====================================================================== patchs

QWidget* createPatchesTool(Workspace& ws)
{
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    // Colonne 0 : petite corbeille (oublier le patch) ; colonne 1 : case d'activation et adresse.
    // Les autres actions (tout réappliquer, importer, exporter, générer un patcher) sont au clic droit.
    auto* t = makeTable({QString(), QObject::tr("Adresse"), QObject::tr("État"), QObject::tr("Origine"), QObject::tr("Modifié")});
    t->setToolTip(QObject::tr("Case cochée : patch appliqué ; décochée : code d'origine remis, patch gardé pour le réactiver.\n"
                              "Double-clic : afficher dans le CPU. Corbeille ou Suppr : oublier le patch.\n"
                              "Clic droit : tout réappliquer, importer, exporter, générer un patcher."));
    t->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    t->horizontalHeader()->resizeSection(1, 200);
    t->horizontalHeader()->resizeSection(2, 120);
    t->horizontalHeader()->resizeSection(3, 220);
    lay->addWidget(t, 1);

    // Ligne : UserRole = adresse (0 si module absent), UserRole+1 = indice d'un patch désactivé (-1 s'il est appliqué).
    // Patchs appliqués et désactivés mêlés, par adresse : une ligne ne change pas de place quand on la coche.
    auto fill = [t, &ws] {
        const QSignalBlocker block(t);
        const auto keep = t->currentRow() >= 0 && t->item(t->currentRow(), 1) ? t->item(t->currentRow(), 1)->text() : QString();
        t->setRowCount(0);
        auto& proc = ws.process();
        struct Row {
            uint64_t address;
            int saved;
            QString label, state, original, patched;
            QColor stateColor, patchedColor;
        };
        std::vector<Row> rows;
        for (auto& [a, orig] : *ws.patches()) {
            QByteArray cur(static_cast<qsizetype>(orig.size()), 0);
            const bool ok = proc.isOpen() && proc.readExact(a, cur.data(), orig.size());
            rows.push_back({a, -1, QString::fromStdString(proc.describeAddress(a)), QObject::tr("appliqué"),
                            hexText(QByteArray(reinterpret_cast<const char*>(orig.data()), static_cast<qsizetype>(orig.size()))),
                            ok ? hexText(cur) : QStringLiteral("??"), theme::code::Changed, theme::code::Changed});
        }
        const auto& saved = ws.savedPatches();
        for (int i = 0; i < saved.size(); ++i) {
            const auto& p = saved[i];
            const auto a = ws.resolve(p.address);
            rows.push_back({a.value_or(0), i, a ? QString::fromStdString(proc.describeAddress(*a)) : p.address,
                            a ? QObject::tr("désactivé") : QObject::tr("module absent"), hexText(p.original), hexText(p.patched),
                            theme::surfaces().TextDim, theme::code::Patch});
        }
        std::stable_sort(rows.begin(), rows.end(), [](const Row& x, const Row& y) {
            return (x.address ? x.address : UINT64_MAX) < (y.address ? y.address : UINT64_MAX);
        });
        for (const Row& r : rows) {
            const int row = t->rowCount();
            t->insertRow(row);
            auto* ad = item(r.label, r.saved < 0 ? theme::code::Address : QColor());
            ad->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(r.address));
            ad->setData(Qt::UserRole + 1, r.saved);
            ad->setFlags(ad->flags() | Qt::ItemIsUserCheckable);
            ad->setCheckState(r.saved < 0 ? Qt::Checked : Qt::Unchecked);
            auto* bin = item(QString());
            bin->setIcon(theme::icon(QStringLiteral("trash")));
            bin->setToolTip(QObject::tr("Oublier"));
            t->setItem(row, 0, bin);
            t->setItem(row, 1, ad);
            t->setItem(row, 2, item(r.state, r.stateColor));
            t->setItem(row, 3, item(r.original));
            t->setItem(row, 4, item(r.patched, r.patchedColor));
            if (r.label == keep) t->setCurrentCell(row, 1);
        }
    };
    auto current = [t]() -> std::pair<uint64_t, int> {
        const int row = t->currentRow();
        if (row < 0 || !t->item(row, 1)) return {0, -1};
        return {t->item(row, 1)->data(Qt::UserRole).toULongLong(), t->item(row, 1)->data(Qt::UserRole + 1).toInt()};
    };
    auto refresh = fill;
    QObject::connect(&ws, &Workspace::patchesChanged, t, refresh);
    QObject::connect(&ws, &Workspace::processChanged, t, refresh);
    QObject::connect(t, &QTableWidget::cellDoubleClicked, t, [current, &ws](int, int c) {
        if (c == 0) return;
        if (auto a = current().first) emit ws.codeRequested(a);
    });
    // Case : active (réécrit le patch) ou désactive (remet le code d'origine, le patch reste dans la liste).
    // Différé : la liste est reconstruite pendant l'opération, pas pendant le signal de sa propre ligne.
    QObject::connect(t, &QTableWidget::itemChanged, t, [w, t, refresh, &ws](QTableWidgetItem* it) {
        if (it->column() != 1) return;
        const bool enable = it->checkState() == Qt::Checked;
        const uint64_t a = it->data(Qt::UserRole).toULongLong();
        const int saved = it->data(Qt::UserRole + 1).toInt();
        if (enable == (saved < 0)) return;
        QMetaObject::invokeMethod(t, [w, refresh, enable, a, saved, &ws] {
            QString err;
            const bool ok = enable ? ws.applySavedPatch(saved, &err) : ws.restorePatch(a, &err);
            if (!ok) {
                refresh(); // case remise dans son état réel
                if (!err.isEmpty()) QMessageBox::warning(w, QObject::tr("Patch"), err);
            }
        }, Qt::QueuedConnection);
    });
    auto applyAll = [w, &ws] {
        QStringList errors;
        for (int i = ws.savedPatches().size() - 1; i >= 0; --i) {
            QString err;
            if (!ws.applySavedPatch(i, &err)) errors << err;
        }
        if (!errors.isEmpty()) QMessageBox::warning(w, QObject::tr("Patchs"), errors.join('\n'));
    };
    // Oublier : retire le patch de la liste (le code d'origine est d'abord remis s'il est appliqué).
    // Différé, comme la case : la liste est reconstruite pendant l'opération.
    auto forget = [w, t, &ws](int row) {
        const auto* ad = t->item(row, 1);
        if (!ad) return;
        const uint64_t a = ad->data(Qt::UserRole).toULongLong();
        const int saved = ad->data(Qt::UserRole + 1).toInt();
        QMetaObject::invokeMethod(t, [w, a, saved, &ws] {
            if (saved >= 0) return ws.forgetSavedPatch(saved);
            QString err;
            if (!ws.restorePatch(a, &err, false) && !err.isEmpty()) QMessageBox::warning(w, QObject::tr("Patch"), err);
        }, Qt::QueuedConnection);
    };
    auto exportList = [w, &ws] {
        const QString path = exportPath(w, QObject::tr("Exporter les patchs"), exportBaseName(ws, QStringLiteral("patches")));
        QString err;
        if (!path.isEmpty() && !ws.exportPatches(path, &err)) QMessageBox::warning(w, QObject::tr("Exporter les patchs"), err);
    };
    auto importList = [w, &ws] {
        const QString title = QObject::tr("Importer des patchs");
        const QString path = importPath(w, title);
        if (path.isEmpty()) return;
        QString err;
        const int n = ws.importPatches(path, &err);
        reportImport(ws, w, title, n, err, QObject::tr("%n patch(s) importé(s).", nullptr, n));
    };
    auto addRows = [w, t, &ws](QList<int> rows) {
        // Relevés d'abord : chaque patch passé à la table reconstruit la liste.
        std::vector<std::pair<QString, uint64_t>> chosen;
        for (const int row : rows)
            if (const auto* ad = t->item(row, 1)) {
                const int saved = ad->data(Qt::UserRole + 1).toInt();
                chosen.emplace_back(saved >= 0 ? ws.savedPatches().at(saved).address : QString(), ad->data(Qt::UserRole).toULongLong());
            }
        QStringList errors;
        int added = 0;
        for (const auto& [savedAddress, address] : chosen) {
            QString err;
            if (ws.patchToTable(savedAddress, address, &err)) ++added;
            else errors << err;
        }
        if (!errors.isEmpty())
            QMessageBox::warning(w, QObject::tr("Table de triche"),
                                 QObject::tr("%n patch(s) ajouté(s) à la table de triche.", nullptr, added) + QStringLiteral("\n\n") + errors.join('\n'));
    };
    QObject::connect(t, &QTableWidget::cellClicked, t, [forget](int row, int c) {
        if (c == 0) forget(row);
    });
    auto* del = new QAction(t);
    del->setShortcut(QKeySequence::Delete);
    del->setShortcutContext(Qt::WidgetShortcut);
    t->addAction(del);
    QObject::connect(del, &QAction::triggered, t, [t, forget] {
        if (t->currentRow() >= 0) forget(t->currentRow());
    });
    t->setContextMenuPolicy(Qt::CustomContextMenu);
    QObject::connect(t, &QWidget::customContextMenuRequested, t,
                     [w, t, forget, applyAll, exportList, importList, addRows, &ws](const QPoint& pos) {
        const QModelIndex idx = t->indexAt(pos);
        const int row = idx.isValid() ? idx.row() : -1;
        QMenu m(w);
        m.setToolTipsVisible(true);
        if (auto* ad = row >= 0 ? t->item(row, 1) : nullptr) {
            const uint64_t a = ad->data(Qt::UserRole).toULongLong();
            const bool applied = ad->checkState() == Qt::Checked;
            m.addAction(applied ? QObject::tr("Désactiver") : QObject::tr("Activer"), t, [t, row] {
                if (auto* it = t->item(row, 1)) it->setCheckState(it->checkState() == Qt::Checked ? Qt::Unchecked : Qt::Checked);
            })->setEnabled(a != 0);
            m.addAction(theme::icon(QStringLiteral("cpu")), QObject::tr("Afficher dans le code"), t, [a, &ws] {
                emit ws.codeRequested(a);
            })->setEnabled(a != 0);
            m.addAction(theme::icon(QStringLiteral("trash")), QObject::tr("Oublier"), t, [forget, row] { forget(row); })
                ->setToolTip(QObject::tr("Retire le patch de la liste (le code d'origine est d'abord remis s'il est appliqué)."));
            m.addAction(theme::icon(QStringLiteral("table")), QObject::tr("Ajouter à la table de triche"), t, [addRows, row] { addRows({row}); })
                ->setToolTip(QObject::tr("Script qui applique ce patch à l'activation et remet le code d'origine à la désactivation : "
                                         "un trainer peut l'activer par une touche."));
            m.addSeparator();
        }
        const bool any = !ws.patches()->empty() || !ws.savedPatches().isEmpty();
        auto* all = m.addAction(QObject::tr("Tout ajouter à la table de triche"), t, [addRows, t] {
            QList<int> rows;
            for (int r = 0; r < t->rowCount(); ++r) rows << r;
            addRows(rows);
        });
        all->setToolTip(QObject::tr("Un script par patch, à activer depuis la table ou par une touche dans un trainer."));
        all->setEnabled(any && ws.isOpen());
        m.addAction(QObject::tr("Tout réappliquer"), t, applyAll)->setEnabled(!ws.savedPatches().isEmpty() && ws.isOpen());
        m.addSeparator();
        auto* imp = m.addAction(QObject::tr("Importer…"), t, importList);
        imp->setToolTip(QObject::tr("Ajoute les patchs d'un fichier exporté (JSON ou CSV), désactivés : cochez-les pour les appliquer."));
        imp->setEnabled(ws.isOpen());
        auto* exp = m.addAction(QObject::tr("Exporter…"), t, exportList);
        exp->setToolTip(QObject::tr("Enregistre la liste des patchs (appliqués et désactivés) en JSON ou en CSV."));
        exp->setEnabled(any);
        auto* gen = m.addAction(theme::icon(QStringLiteral("patch")), QObject::tr("Générer un patcher…"), t,
                                [w, &ws] { PatchExportDialog(ws, w).exec(); });
        gen->setToolTip(QObject::tr("Exécutable autonome qui reproduit ces patchs : patcher (modifie le fichier) ou "
                                    "loader (lance le programme et le patche en mémoire)."));
        gen->setEnabled(any);
        m.exec(t->viewport()->mapToGlobal(pos));
    });
    refresh();
    return w;
}

// ====================================================================== notes

QWidget* createNotesTool(Workspace& ws)
{
    // Colonne 0 : petite corbeille (retirer la note), comme dans les points d'arrêt et les patchs.
    auto* t = makeTable({QString(), QObject::tr("Type"), QObject::tr("Adresse"), QObject::tr("Texte")});
    t->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    t->horizontalHeader()->resizeSection(1, 110);
    t->horizontalHeader()->resizeSection(2, 220);
    t->setToolTip(QObject::tr("Commentaires (;), marque-pages (Ctrl+B) et étiquettes (N) posés dans le CPU.\n"
                              "Double-clic : y aller · Corbeille ou Suppr : retirer · Clic droit : tout retirer."));
    enum Kind { Comment, Bookmark, Label };
    auto fill = [t, &ws] {
        const int keep = t->currentRow();
        t->setRowCount(0);
        auto add = [&](int kind, const QString& expr, const QString& text) {
            const int row = t->rowCount();
            t->insertRow(row);
            static const QString names[] = {QObject::tr("Commentaire"), QObject::tr("Marque-page"), QObject::tr("Étiquette")};
            auto* bin = item(QString());
            bin->setIcon(theme::icon(QStringLiteral("trash")));
            bin->setToolTip(QObject::tr("Retirer"));
            t->setItem(row, 0, bin);
            auto* k = item(names[kind], kind == Label ? theme::Accent : QColor());
            k->setData(Qt::UserRole, kind);
            k->setData(Qt::UserRole + 1, expr);
            t->setItem(row, 1, k);
            const auto a = ws.resolve(expr);
            t->setItem(row, 2, item(a ? QString::fromStdString(ws.process().describeAddress(*a)) : expr, theme::code::Address));
            t->setItem(row, 3, item(text, kind == Comment ? theme::code::Note : QColor()));
        };
        const auto& labels = ws.labels();
        for (auto it = labels.cbegin(); it != labels.cend(); ++it) add(Label, it.key(), it.value());
        for (auto& n : ws.table()->bookmarks()) add(Bookmark, n.address, n.text);
        for (auto& n : ws.table()->comments()) add(Comment, n.address, n.text);
        if (keep >= 0 && t->rowCount()) t->setCurrentCell(std::min(keep, t->rowCount() - 1), 1);
    };
    QObject::connect(&ws, &Workspace::labelsChanged, t, fill);
    QObject::connect(ws.table(), &CheatTableModel::notesChanged, t, fill);
    QObject::connect(&ws, &Workspace::processChanged, t, fill);
    auto removeNote = [&ws](int kind, const QString& expr) {
        if (kind == Comment) ws.table()->setComment(expr, QString());
        else if (kind == Bookmark) ws.table()->removeBookmark(expr);
        else ws.removeLabel(expr);
    };
    // Différé : la liste est reconstruite pendant le retrait, pas pendant le signal de sa propre ligne.
    auto remove = [t, removeNote](int row) {
        const auto* k = row >= 0 ? t->item(row, 1) : nullptr;
        if (!k) return;
        const int kind = k->data(Qt::UserRole).toInt();
        const QString expr = k->data(Qt::UserRole + 1).toString();
        QMetaObject::invokeMethod(t, [removeNote, kind, expr] { removeNote(kind, expr); }, Qt::QueuedConnection);
    };
    auto removeAll = [t, removeNote] {
        std::vector<std::pair<int, QString>> all;
        for (int r = 0; r < t->rowCount(); ++r)
            if (const auto* k = t->item(r, 1)) all.emplace_back(k->data(Qt::UserRole).toInt(), k->data(Qt::UserRole + 1).toString());
        QMetaObject::invokeMethod(t, [removeNote, all] {
            for (const auto& [kind, expr] : all) removeNote(kind, expr);
        }, Qt::QueuedConnection);
    };
    QObject::connect(t, &QTableWidget::cellClicked, t, [remove](int row, int c) {
        if (c == 0) remove(row);
    });
    QObject::connect(t, &QTableWidget::cellDoubleClicked, t, [t, &ws](int row, int c) {
        if (c == 0 || !t->item(row, 1)) return;
        if (auto a = ws.resolve(t->item(row, 1)->data(Qt::UserRole + 1).toString())) emit ws.codeRequested(*a);
    });
    auto* del = new QAction(t);
    del->setShortcut(QKeySequence::Delete);
    del->setShortcutContext(Qt::WidgetShortcut);
    QObject::connect(del, &QAction::triggered, t, [t, remove] { remove(t->currentRow()); });
    t->addAction(del);
    t->setContextMenuPolicy(Qt::CustomContextMenu);
    QObject::connect(t, &QWidget::customContextMenuRequested, t, [t, remove, removeAll, &ws](const QPoint& pos) {
        const QModelIndex idx = t->indexAt(pos);
        const int row = idx.isValid() ? idx.row() : -1;
        QMenu m(t);
        if (const auto* k = row >= 0 ? t->item(row, 1) : nullptr) {
            const auto a = ws.resolve(k->data(Qt::UserRole + 1).toString());
            m.addAction(theme::icon(QStringLiteral("cpu")), QObject::tr("Afficher dans le code"), t, [a, &ws] {
                if (a) emit ws.codeRequested(*a);
            })->setEnabled(a.has_value());
            m.addAction(theme::icon(QStringLiteral("trash")), QObject::tr("Retirer"), t, [remove, row] { remove(row); });
            m.addSeparator();
        }
        m.addAction(QObject::tr("Tout retirer"), t, removeAll)->setEnabled(t->rowCount() > 0);
        m.exec(t->viewport()->mapToGlobal(pos));
    });
    fill();
    return t;
}
