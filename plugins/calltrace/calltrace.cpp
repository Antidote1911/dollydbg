// Greffon : traceur d'appels (façon ltrace / API Monitor).
//
// On choisit des fonctions (par nom : malloc, fopen, send… ou, sous Wine, CreateFileW, VirtualProtect…).
// DollyDbg pose sur chacune un point d'arrêt qui note l'appel puis laisse le programme continuer, sans
// l'arrêter. Chaque appel est enregistré avec l'heure, le thread, les premiers arguments (décodés selon la
// convention d'appel) et l'appelant. Double-clic sur une ligne : aller à l'appelant dans le désassembleur.
//
// Les points d'arrêt « journal » appellent leur fonction dans le fil du débogueur ; on marshalle vers
// l'interface par un signal Qt en file d'attente.
#include "debugger.hpp"
#include "dollydbgplugin.h"
#include "process.hpp"
#include "symbols.hpp"
#include "watcher.hpp"
#include "workspace.h"

#include <QCheckBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMap>
#include <QMenu>
#include <QMessageBox>
#include <QSet>
#include <QFile>
#include <QFileDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPushButton>
#include <QRegularExpression>
#include <QTime>
#include <QTreeWidget>
#include <QToolButton>
#include <QVBoxLayout>

#include <cstdint>
#include <algorithm>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

// Jeux de fonctions proposés par défaut.
const char* kPosix[] = {"malloc", "free", "calloc", "realloc", "memcpy", "strcmp", "strlen", "open", "read",
                        "write", "fopen", "fread", "send", "recv", "connect", nullptr};
const char* kWindows[] = {"CreateFileW", "CreateFileA", "ReadFile", "WriteFile", "VirtualProtect", "VirtualAlloc",
                          "LoadLibraryW", "GetProcAddress", "send", "recv", "RegOpenKeyExW", nullptr};

class CallTraceTool : public QWidget {
    Q_OBJECT
public:
    explicit CallTraceTool(Workspace& ws) : ws_(ws)
    {
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(8, 8, 8, 8);

        auto* top = new QHBoxLayout;
        input_ = new QLineEdit;
        input_->setObjectName("callTraceFunctions");
        input_->setPlaceholderText(tr("Fonctions séparées par des espaces (nom ou adresse)"));
        top->addWidget(input_, 1);
        startB_ = new QPushButton(tr("Tracer"));
        clearB_ = new QPushButton(tr("Vider"));
        profileB_ = new QPushButton(tr("Profil"));
        exportB_ = new QToolButton;
        exportB_->setText(tr("Exporter"));
        exportB_->setPopupMode(QToolButton::InstantPopup);
        auto* exportMenu = new QMenu(exportB_);
        exportMenu->addAction(tr("CSV…"), this, [this] { exportLog(false); });
        exportMenu->addAction(tr("JSON…"), this, [this] { exportLog(true); });
        exportMenu->addSeparator();
        exportMenu->addAction(tr("Profil CSV…"), this, [this] { exportProfile(false); });
        exportMenu->addAction(tr("Profil JSON…"), this, [this] { exportProfile(true); });
        exportB_->setMenu(exportMenu);
        top->addWidget(startB_);
        top->addWidget(clearB_);
        top->addWidget(profileB_);
        top->addWidget(exportB_);
        lay->addLayout(top);

        status_ = new QLabel;
        lay->addWidget(status_);

        table_ = new QTreeWidget;
        table_->setColumnCount(6);
        table_->setHeaderLabels({tr("Heure"), tr("Thread"), tr("Fonction"), tr("Arguments"), tr("Retour"), tr("Appelé depuis")});
        table_->setRootIsDecorated(false);
        table_->setUniformRowHeights(true);
        table_->header()->setStretchLastSection(true);
        lay->addWidget(table_, 1);

        connect(startB_, &QPushButton::clicked, this, [this] { tracing_ ? stop() : start(); });
        connect(clearB_, &QPushButton::clicked, this, [this] { table_->clear(); count_ = 0; profile_.clear(); });
        connect(profileB_, &QPushButton::clicked, this, &CallTraceTool::showProfile);
        connect(table_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* it) {
            bool ok = false;
            const qulonglong a = it->data(5, Qt::UserRole).toULongLong(&ok);
            if (ok) emit ws_.codeRequested(a);
        });
        connect(this, &CallTraceTool::called, this, &CallTraceTool::onCalled, Qt::QueuedConnection);
        connect(&ws_, &Workspace::callTraceRequested, this, [this](uint64_t address) {
            emit ws_.toolRequested(QStringLiteral("calltrace"));
            if (tracing_) {
                status_->setText(tr("Arrêtez la trace avant d’ajouter une fonction."));
                return;
            }
            const QString target = QStringLiteral("0x%1").arg(address, 0, 16);
            auto names = selectedFunctions();
            if (!names.contains(target, Qt::CaseInsensitive)) {
                names << target;
                inserted_ << target;
                input_->setText(names.join(' '));
            }
            input_->setFocus();
        });
        connect(&ws_, &Workspace::processChanged, this, [this] {
            stop();
            // Les adresses proposées dans la liste des fonctions ne valent que pour ce processus.
            auto names = selectedFunctions();
            for (const auto& address : std::as_const(inserted_)) names.removeAll(address);
            inserted_.clear();
            input_->setText(names.join(' '));
            proposeDefaults();
        });
        connect(&ws_, &Workspace::debugStateChanged, this, [this] { if (!ws_.attached()) stop(); });
        proposeDefaults();
    }

    ~CallTraceTool() override { stop(); }

signals:
    void called(QString function, quint32 tid, QString args, QString result, quint64 caller);

private:
    struct ProfileEntry {
        int calls = 0;
        QSet<QString> samples;
    };

    QStringList selectedFunctions() const
    {
        if (input_->text() == defaults_) return {};
        return input_->text().simplified().split(' ', Qt::SkipEmptyParts);
    }

    void proposeDefaults()
    {
        if (!input_->text().trimmed().isEmpty()) return;
        const bool windows = isWindows();
        QStringList names;
        for (const char** p = windows ? kWindows : kPosix; *p; ++p) names << QString::fromUtf8(*p);
        defaults_ = names.join(' ');
        input_->setText(defaults_);
    }

    bool isWindows() const
    {
        if (!ws_.isOpen()) return false;
        const std::string path = ws_.process().path();
        if (path.size() >= 4 && path.compare(path.size() - 4, 4, ".exe") == 0) return true;
        for (const auto& m : ws_.process().modules())
            if (m.name.size() >= 4 && (m.name.compare(m.name.size() - 4, 4, ".dll") == 0
                                       || m.name.compare(m.name.size() - 4, 4, ".exe") == 0))
                return true;
        return false;
    }

    void start()
    {
        if (!ws_.isOpen()) {
            status_->setText(tr("Ouvrez un processus."));
            return;
        }
        if (!ws_.attached()) {
            QString err;
            if (!ws_.attach(&err)) {
                status_->setText(tr("Le débogueur doit être attaché : %1").arg(err));
                return;
            }
        }
        cm::DebugSession* dbg = ws_.debugger();
        if (!dbg) return;
        windows_ = isWindows();
        is64_ = ws_.process().is64Bit();

        int ok = 0, fail = 0;
        const QStringList names = input_->text().split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
        for (const QString& name : names) {
            auto addr = resolve(name);
            if (!addr) {
                ++fail;
                continue;
            }
            const QString label = name;
            std::string err;
            // Point d'arrêt « journal » : note l'appel puis laisse continuer (non bloquant).
            const int id = dbg->addBreakpoint(*addr, cm::WatchKind::Execute, 1, false, &err, cm::BreakpointAction::Log,
                                              [this, label](const cm::CpuRegisters& regs, uint32_t tid) { onHit(label, regs, tid); });
            if (id) {
                ids_.push_back(id);
                ++ok;
            } else {
                ++fail;
            }
        }
        if (ok == 0) {
            status_->setText(tr("Aucune fonction trouvée (symboles chargés ?)."));
            return;
        }
        tracing_ = true;
        startB_->setText(tr("Arrêter"));
        input_->setEnabled(false);
        status_->setText(tr("Traçage de %1 fonction(s)%2.").arg(ok).arg(fail ? tr(", %1 introuvable(s)").arg(fail) : QString()));
    }

    void stop()
    {
        if (!tracing_) return;
        if (cm::DebugSession* dbg = ws_.debugger())
            for (int id : ids_) dbg->removeBreakpoint(id);
        if (cm::DebugSession* dbg = ws_.debugger())
            for (int id : returnIds_) dbg->removeBreakpoint(id);
        ids_.clear();
        returnIds_.clear();
        tracing_ = false;
        startB_->setText(tr("Tracer"));
        input_->setEnabled(true);
    }

    std::optional<uint64_t> resolve(const QString& name)
    {
        if (auto a = ws_.symbols()->addressOf(name.toStdString())) return a;
        return ws_.resolve(name).has_value() ? ws_.resolve(name) : std::nullopt;
    }

    // Appelé dans le fil du débogueur : le processus est arrêté sur le point d'arrêt, la lecture est sûre.
    void onHit(const QString& label, const cm::CpuRegisters& regs, uint32_t tid)
    {
        const uint64_t sp = regs.rsp;
        const uint64_t caller = ws_.process().readPointer(sp).value_or(0); // [rsp] = adresse de retour
        QStringList args;
        for (int i = 0; i < 4; ++i) args << describeArg(argValue(regs, sp, i));
        QString result = QStringLiteral("…");
        if (caller) {
            if (auto* dbg = ws_.debugger()) {
                auto idBox = std::make_shared<int>(0);
                const int id = dbg->addBreakpoint(caller, cm::WatchKind::Execute, 1, false, nullptr, cm::BreakpointAction::Log,
                                                  [this, label, tid, idBox](const cm::CpuRegisters& r, uint32_t hitTid) {
                                                      if (hitTid == tid) onReturn(label, tid, r, *idBox);
                                                  });
                *idBox = id;
                if (id) returnIds_.push_back(id);
            }
        }
        emit called(label, tid, args.join(QStringLiteral(", ")), result, caller);
    }

    QString returnValue(const cm::CpuRegisters& regs) const
    {
        return QStringLiteral("0x%1").arg(is64_ ? regs.rax : uint32_t(regs.rax), 0, 16);
    }

    void onReturn(const QString& label, uint32_t tid, const cm::CpuRegisters& regs, int breakpoint)
    {
        if (auto* dbg = ws_.debugger()) dbg->removeBreakpoint(breakpoint);
        returnIds_.erase(std::remove(returnIds_.begin(), returnIds_.end(), breakpoint), returnIds_.end());
        emit called(label, tid, {}, returnValue(regs), 0);
    }

    uint64_t argValue(const cm::CpuRegisters& r, uint64_t sp, int i)
    {
        if (is64_) {
            if (windows_) { // Windows x64 : rcx, rdx, r8, r9
                switch (i) { case 0: return r.rcx; case 1: return r.rdx; case 2: return r.r8; case 3: return r.r9; }
            } else { // System V : rdi, rsi, rdx, rcx, r8, r9
                switch (i) { case 0: return r.rdi; case 1: return r.rsi; case 2: return r.rdx; case 3: return r.rcx; }
            }
            return 0;
        }
        // 32 bits : arguments sur la pile, après l'adresse de retour ([esp+4], [esp+8]…).
        return ws_.process().readPointer(sp + 4 + static_cast<uint64_t>(i) * 4).value_or(0)
               & (is64_ ? ~0ULL : 0xFFFFFFFFULL);
    }

    QString describeArg(uint64_t v)
    {
        QString s = QStringLiteral("0x%1").arg(v, 0, 16);
        if (v == 0) return s + QStringLiteral(" (null)");
        // Si la valeur pointe vers du texte lisible, le montrer (utile pour les noms de fichiers, URL…).
        if (v > 0x10000) {
            char buf[49];
            const size_t n = ws_.process().read(v, buf, sizeof buf - 1);
            if (n >= 2) {
                buf[n] = 0;
                int printable = 0, total = 0;
                for (size_t i = 0; i < n && buf[i]; ++i) {
                    ++total;
                    if (buf[i] >= 0x20 && static_cast<unsigned char>(buf[i]) < 0x7F) ++printable;
                }
                if (total >= 2 && printable == total)
                    return s + QStringLiteral(" (char*) \"%1\"").arg(QString::fromLatin1(buf, static_cast<int>(total)));
            }
            // Une adresse alignée et lisible est plus probablement un pointeur qu'un entier.
            if ((v & 7) == 0) return s + QStringLiteral(" (ptr)");
        }
        if (v <= 0xFFFFFFFFu) return s + QStringLiteral(" (u32=%1)").arg(v);
        return s + QStringLiteral(" (u64)");
    }

    void onCalled(QString function, quint32 tid, QString args, QString result, quint64 caller)
    {
        if (!args.isEmpty()) {
            auto& profile = profile_[function];
            ++profile.calls;
            if (profile.samples.size() < 8) profile.samples.insert(args);
        }
        QString from = QStringLiteral("0x%1").arg(caller, 0, 16);
        if (caller) {
            if (auto sym = ws_.symbols()->lookup(caller))
                from = QString::fromStdString(sym->shortName)
                       + (sym->offset ? QStringLiteral("+%1").arg(sym->offset, 0, 16) : QString());
            else if (auto m = ws_.process().moduleAt(caller))
                from = QStringLiteral("%1+%2").arg(QString::fromStdString(m->name)).arg(caller - m->base, 0, 16);
        }
        auto* it = new QTreeWidgetItem(table_, {QTime::currentTime().toString(QStringLiteral("HH:mm:ss.zzz")),
                                                QString::number(tid), function, args, result, from});
        it->setData(5, Qt::UserRole, QVariant::fromValue<qulonglong>(caller));
        // Garde au plus 5000 lignes (les plus anciennes partent).
        if (++count_ > 5000) {
            delete table_->takeTopLevelItem(0);
            --count_;
        }
        table_->scrollToBottom();
    }

    void showProfile()
    {
        if (profile_.isEmpty()) {
            QMessageBox::information(this, tr("Profil des appels"), tr("Aucun appel enregistré."));
            return;
        }
        QString text;
        for (auto it = profile_.cbegin(); it != profile_.cend(); ++it)
            text += tr("%1 : %2 appel(s)").arg(it.key()).arg(it.value().calls) +
                    (it.value().samples.isEmpty() ? QString() : tr(" — arguments : %1").arg(it.value().samples.values().join(QStringLiteral(" · ")))) +
                    QLatin1Char('\n');
        QMessageBox::information(this, tr("Profil des appels"), text);
    }

    void exportLog(bool json)
    {
        const QString suffix = json ? QStringLiteral(".json") : QStringLiteral(".csv");
        QString path = QFileDialog::getSaveFileName(this, tr("Exporter le journal"), QStringLiteral("trace") + suffix,
                                                    json ? tr("JSON (*.json)") : tr("CSV (*.csv)"));
        if (path.isEmpty()) return;
        if (!path.endsWith(suffix, Qt::CaseInsensitive)) path += suffix;
        QByteArray output;
        if (json) {
            QJsonArray rows;
            for (int i = 0; i < table_->topLevelItemCount(); ++i) {
                auto* item = table_->topLevelItem(i);
                QJsonObject row;
                row[QStringLiteral("time")] = item->text(0);
                row[QStringLiteral("thread")] = item->text(1);
                row[QStringLiteral("function")] = item->text(2);
                row[QStringLiteral("arguments")] = item->text(3);
                row[QStringLiteral("return")] = item->text(4);
                row[QStringLiteral("caller")] = item->text(5);
                rows.append(row);
            }
            output = QJsonDocument(rows).toJson(QJsonDocument::Indented);
        } else {
            auto csv = [](const QString& value) {
                QString s = value;
                s.replace(QLatin1Char('"'), QStringLiteral("\"\""));
                return QStringLiteral("\"") + s + QStringLiteral("\"");
            };
            QString text = QStringLiteral("time,thread,function,arguments,return,caller\n");
            for (int i = 0; i < table_->topLevelItemCount(); ++i) {
                auto* item = table_->topLevelItem(i);
                for (int col = 0; col < 6; ++col) {
                    if (col) text += QLatin1Char(',');
                    text += csv(item->text(col));
                }
                text += QLatin1Char('\n');
            }
            output = text.toUtf8();
        }
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly) || file.write(output) != output.size())
            QMessageBox::warning(this, tr("Exporter"), tr("Impossible d'écrire le fichier."));
    }

    void exportProfile(bool json)
    {
        if (profile_.isEmpty()) {
            QMessageBox::information(this, tr("Profil des appels"), tr("Aucun appel enregistré."));
            return;
        }
        const QString suffix = json ? QStringLiteral(".json") : QStringLiteral(".csv");
        QString path = QFileDialog::getSaveFileName(this, tr("Exporter le profil"), QStringLiteral("profil") + suffix,
                                                    json ? tr("JSON (*.json)") : tr("CSV (*.csv)"));
        if (path.isEmpty()) return;
        if (!path.endsWith(suffix, Qt::CaseInsensitive)) path += suffix;
        QByteArray output;
        if (json) {
            QJsonArray rows;
            for (auto it = profile_.cbegin(); it != profile_.cend(); ++it) {
                QJsonObject row;
                row[QStringLiteral("function")] = it.key();
                row[QStringLiteral("calls")] = it.value().calls;
                QJsonArray samples;
                for (const QString& sample : it.value().samples) samples.append(sample);
                row[QStringLiteral("argumentSamples")] = samples;
                rows.append(row);
            }
            output = QJsonDocument(rows).toJson(QJsonDocument::Indented);
        } else {
            QString text = QStringLiteral("function,calls\n");
            for (auto it = profile_.cbegin(); it != profile_.cend(); ++it) {
                QString name = it.key();
                name.replace(QLatin1Char('"'), QStringLiteral("\"\""));
                QString samples = it.value().samples.values().join(QStringLiteral(" · "));
                samples.replace(QLatin1Char('"'), QStringLiteral("\"\""));
                text += QStringLiteral("\"") + name + QStringLiteral("\",") + QString::number(it.value().calls) +
                        QStringLiteral(",\"") + samples + QStringLiteral("\"\n");
            }
            output = text.toUtf8();
        }
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly) || file.write(output) != output.size())
            QMessageBox::warning(this, tr("Exporter"), tr("Impossible d'écrire le fichier."));
    }

    Workspace& ws_;
    QLineEdit* input_ = nullptr;
    QString defaults_;
    QStringList inserted_;
    QPushButton* startB_ = nullptr;
    QPushButton* clearB_ = nullptr;
    QPushButton* profileB_ = nullptr;
    QToolButton* exportB_ = nullptr;
    QLabel* status_ = nullptr;
    QTreeWidget* table_ = nullptr;
    std::vector<int> ids_;
    std::vector<int> returnIds_;
    bool tracing_ = false, windows_ = false, is64_ = true;
    int count_ = 0;
    QMap<QString, ProfileEntry> profile_;
};

} // namespace

class CallTracePlugin : public QObject, public DollyDbgPlugin {
    Q_OBJECT
    Q_PLUGIN_METADATA(IID DollyDbgPlugin_iid)
    Q_INTERFACES(DollyDbgPlugin)

public:
    QString name() const override { return QStringLiteral("Traceur d'appels"); }
    QString description() const override { return QStringLiteral("Note les appels à des fonctions choisies, sans arrêter le programme."); }
    void registerTools() override
    {
        tools::add({QStringLiteral("calltrace"), QObject::tr("Traceur d'appels"), QStringLiteral("trace"),
                    QObject::tr("Greffons"), [](Workspace& ws) { return new CallTraceTool(ws); }});
    }
};

#include "calltrace.moc"
