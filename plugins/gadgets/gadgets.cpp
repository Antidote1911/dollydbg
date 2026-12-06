// Greffon : chercheur de gadgets ROP (comme edb).
//
// Cherche dans le code exécutable les courtes suites d'instructions terminées par « ret » (ou « syscall »),
// utilisables pour la construction de chaînes ROP (épreuves d'exploitation, étude de failles). On peut
// filtrer par texte (« pop rdi ; ret »), exclure les gadgets dont l'adresse contient un octet interdit
// (00, 0A…) et exporter la liste au format Python. Double-clic : aller au gadget dans le désassembleur.
//
// La recherche tourne en arrière-plan (le processus peut avoir beaucoup de code) ; les résultats arrivent
// par un signal Qt en file d'attente.
#include "disasm.hpp"
#include "dollydbgplugin.h"
#include "process.hpp"
#include "workspace.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QThread>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <atomic>
#include <cstdint>
#include <memory>
#include <algorithm>
#include <string>
#include <unordered_set>
#include <vector>

namespace {

struct Gadget {
    uint64_t address = 0;
    int length = 0;
    QString text;
};

constexpr int kMaxGadgets = 40000;
constexpr int kMaxBytes = 24;   // recul maximal avant le terminateur
constexpr int kMaxInsns = 8;    // instructions maximum dans un gadget

// Recherche faite dans un fil séparé : copie des régions de code et octets lus d'avance.
class Search : public QObject {
    Q_OBJECT
public:
    struct Region {
        uint64_t base = 0;
        bool is64 = true;
        std::vector<uint8_t> bytes;
    };
    Search(std::vector<Region> regions, bool syscalls, bool jop)
        : regions_(std::move(regions)), syscalls_(syscalls), jop_(jop) {}
    void cancel() { cancel_ = true; }

public slots:
    void run()
    {
        for (const Region& r : regions_) {
            if (cancel_) break;
            scan(r, result);
            if (static_cast<int>(result.size()) >= kMaxGadgets) break;
        }
        emit finished(cancel_.load()); // 'result' est lu par l'interface après ce signal (barrière mémoire)
    }

signals:
    void finished(bool cancelled);

public:
    std::vector<Gadget> result; // rempli par run(), lu par l'interface une fois 'finished' reçu

private:
    // Une seule instruction par position, décodée une fois sans texte et mise en cache (bit7 = décodée,
    // bits0-3 = longueur ou 0 si indécodable, bit4 = admise au milieu d'un gadget, bit5 = terminateur).
    uint8_t decodeAt(const Region& r, std::vector<uint8_t>& cache, size_t off)
    {
        uint8_t& c = cache[off];
        if (c & 0x80) return c;
        const cm::FastInsn fi = cm::decodeFast(r.bytes.data() + off, std::min<size_t>(r.bytes.size() - off, 15), r.is64);
        c = 0x80;
        if (fi.length) {
            c |= static_cast<uint8_t>(fi.length & 0xF);
            if (!fi.controlFlow) c |= 0x10;                      // admise au milieu
            const bool directJop = jop_ && off + 1 < r.bytes.size() && r.bytes[off] == 0xFF &&
                                   (r.bytes[off + 1] & 0xC0) == 0xC0 &&
                                   ((((r.bytes[off + 1] >> 3) & 7) == 2) || (((r.bytes[off + 1] >> 3) & 7) == 4));
            if (fi.ret || (syscalls_ && fi.syscall) || directJop) c |= 0x20; // terminateur
        }
        return c;
    }

    void scan(const Region& r, std::vector<Gadget>& out)
    {
        const uint8_t* data = r.bytes.data();
        const size_t len = r.bytes.size();
        std::vector<uint8_t> cache(len, 0);
        for (size_t t = 0; t < len; ++t) {
            if ((t & 0xFFFF) == 0 && (cancel_ || static_cast<int>(out.size()) >= kMaxGadgets)) return;
            const uint8_t b = data[t];
            const bool maybeRet = b == 0xC3 || b == 0xC2 || b == 0xCB || b == 0xCA;
            const bool maybeSys = syscalls_ && t + 1 < len && b == 0x0F && data[t + 1] == 0x05;
            const bool maybeJop = jop_ && t + 1 < len && b == 0xFF && (data[t + 1] & 0xC0) == 0xC0 &&
                                  (((data[t + 1] >> 3) & 7) == 2 || ((data[t + 1] >> 3) & 7) == 4);
            if (!maybeRet && !maybeSys && !maybeJop) continue;
            const uint8_t tc = decodeAt(r, cache, t);
            if (!(tc & 0x20)) continue; // pas vraiment un terminateur une fois décodé
            const size_t termEnd = t + (tc & 0xF);
            QString termText; // construit (re-décodage avec texte) au premier gadget trouvé

            // Remonte : pour chaque début possible, suit la chaîne d'instructions (décodages en cache) et
            // garde celles qui pavent exactement jusqu'au terminateur.
            for (int back = 1; back <= kMaxBytes && back <= static_cast<int>(t); ++back) {
                const size_t start = t - static_cast<size_t>(back);
                size_t pos = start;
                int count = 0;
                bool ok = true;
                while (pos < t) {
                    const uint8_t c = decodeAt(r, cache, pos);
                    const uint8_t l = c & 0xF;
                    if (l == 0 || !(c & 0x10) || ++count > kMaxInsns) { ok = false; break; }
                    pos += l;
                }
                if (!ok || pos != t) continue; // débordé le terminateur ou instruction interdite au milieu
                if (termText.isNull()) termText = text(r, t, termEnd);
                out.push_back({r.base + start, static_cast<int>(termEnd - start), text(r, start, t) + QStringLiteral(" ; ") + termText});
                if (static_cast<int>(out.size()) >= kMaxGadgets) return;
            }
        }
    }

    // Texte des instructions de [from, to) (re-décodage : appelé seulement pour les gadgets retenus).
    QString text(const Region& r, size_t from, size_t to)
    {
        QStringList parts;
        auto seq = cm::disassemble(r.bytes.data() + from, to - from, r.base + from, r.is64, kMaxInsns + 1);
        for (const auto& ins : seq) parts << QString::fromStdString(ins.text());
        return parts.join(QStringLiteral(" ; "));
    }

    std::vector<Region> regions_;
    bool syscalls_;
    bool jop_;
    std::atomic<bool> cancel_{false};
};

class GadgetTool : public QWidget {
    Q_OBJECT
public:
    explicit GadgetTool(Workspace& ws) : ws_(ws)
    {
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(8, 8, 8, 8);

        auto* top = new QHBoxLayout;
        module_ = new QComboBox;
        top->addWidget(module_, 1);
        syscalls_ = new QCheckBox(tr("syscall"));
        syscalls_->setToolTip(tr("Inclure les gadgets terminés par syscall."));
        top->addWidget(syscalls_);
        jop_ = new QCheckBox(tr("JOP"));
        jop_->setToolTip(tr("Inclure les gadgets terminés par jmp/call registre."));
        top->addWidget(jop_);
        scanB_ = new QPushButton(tr("Chercher"));
        top->addWidget(scanB_);
        lay->addLayout(top);

        auto* row = new QHBoxLayout;
        filter_ = new QLineEdit;
        filter_->setPlaceholderText(tr("Filtre : pop rdi ; ret"));
        row->addWidget(filter_, 1);
        bad_ = new QLineEdit;
        bad_->setPlaceholderText(tr("Octets interdits : 00 0a"));
        bad_->setMaximumWidth(160);
        row->addWidget(bad_);
        sort_ = new QComboBox;
        sort_->addItem(tr("Adresse"));
        sort_->addItem(tr("Longueur"));
        sort_->setToolTip(tr("Ordre d'affichage des gadgets."));
        row->addWidget(sort_);
        unique_ = new QCheckBox(tr("Dédoublonner"));
        unique_->setToolTip(tr("Ne conserver qu'une adresse par texte de gadget."));
        row->addWidget(unique_);
        exportB_ = new QPushButton(tr("Copier (Python)"));
        row->addWidget(exportB_);
        lay->addLayout(row);

        status_ = new QLabel;
        lay->addWidget(status_);

        list_ = new QTreeWidget;
        list_->setColumnCount(2);
        list_->setHeaderLabels({tr("Adresse"), tr("Gadget")});
        list_->setRootIsDecorated(false);
        list_->setUniformRowHeights(true);
        list_->setAlternatingRowColors(true);
        list_->header()->setStretchLastSection(true);
        lay->addWidget(list_, 1);

        connect(scanB_, &QPushButton::clicked, this, [this] { scanning_ ? cancel() : scan(); });
        connect(filter_, &QLineEdit::textChanged, this, [this] { applyFilter(); });
        connect(bad_, &QLineEdit::textChanged, this, [this] { applyFilter(); });
        connect(sort_, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] { rebuildList(); });
        connect(unique_, &QCheckBox::toggled, this, [this] { rebuildList(); });
        connect(exportB_, &QPushButton::clicked, this, [this] { exportPython(); });
        connect(list_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* it) {
            bool ok = false;
            const qulonglong a = it->data(0, Qt::UserRole).toULongLong(&ok);
            if (ok) emit ws_.codeRequested(a);
        });
        connect(&ws_, &Workspace::processChanged, this, [this] { fillModules(); });
        fillModules();
    }

    ~GadgetTool() override { stopThread(); }

private:
    void fillModules()
    {
        module_->clear();
        module_->addItem(tr("Tous les modules"), QVariant::fromValue<qulonglong>(0));
        if (ws_.isOpen())
            for (const auto& m : ws_.process().modules())
                module_->addItem(QString::fromStdString(m.name), QVariant::fromValue<qulonglong>(m.base));
    }

    void scan()
    {
        if (!ws_.isOpen()) {
            status_->setText(tr("Ouvrez un processus."));
            return;
        }
        if (!cm::disassemblerAvailable()) {
            status_->setText(tr("Désassembleur indisponible."));
            return;
        }
        list_->clear();
        gadgets_.clear();
        const uint64_t only = module_->currentData().toULongLong();

        std::vector<Search::Region> regions;
        size_t totalBytes = 0;
        for (const auto& reg : ws_.process().regions()) {
            if (!reg.executable || !reg.readable) continue;
            if (only) {
                auto m = ws_.process().moduleAt(reg.base);
                if (!m || m->base != only) continue;
            }
            const size_t size = static_cast<size_t>(std::min<uint64_t>(reg.size, 32 * 1024 * 1024));
            std::vector<uint8_t> bytes(size);
            const size_t n = ws_.process().read(reg.base, bytes.data(), size);
            bytes.resize(n);
            if (n == 0) continue;
            totalBytes += n;
            regions.push_back({reg.base, ws_.process().codeIs64(reg.base), std::move(bytes)});
        }
        if (regions.empty()) {
            status_->setText(tr("Aucune région de code exécutable."));
            return;
        }

        thread_ = new QThread(this);
        search_ = new Search(std::move(regions), syscalls_->isChecked(), jop_->isChecked());
        search_->moveToThread(thread_);
        connect(thread_, &QThread::started, search_, &Search::run);
        connect(search_, &Search::finished, this, &GadgetTool::onFinished);
        scanning_ = true;
        scanB_->setText(tr("Annuler"));
        status_->setText(tr("Recherche dans %1 Kio de code…").arg(totalBytes / 1024));
        thread_->start();
    }

    void cancel()
    {
        if (search_) search_->cancel();
    }

    // Arrête le fil de travail et libère ses objets (appelé depuis le fil de l'interface, le fil arrêté).
    void stopThread()
    {
        if (search_) search_->cancel();
        if (thread_) {
            thread_->quit();
            thread_->wait();
            delete thread_; // search_ n'est pas son enfant (moveToThread ne reparente pas)
            thread_ = nullptr;
        }
        delete search_;
        search_ = nullptr;
    }

    void onFinished(bool cancelled)
    {
        // 'finished' est reçu dans le fil de l'interface : le run() du fil de travail est terminé, la
        // lecture de 'result' est sûre. On arrête proprement le fil (sans attente croisée avec un quit en file).
        if (search_) gadgets_ = std::move(search_->result);
        stopThread();
        scanning_ = false;
        scanB_->setText(tr("Chercher"));
        const int digits = ws_.isOpen() ? ws_.process().addressDigits() : 12;
        rebuildList();
        status_->setText(cancelled ? tr("Annulé — %n gadget(s).", nullptr, static_cast<int>(gadgets_.size()))
                                   : tr("%n gadget(s).", nullptr, static_cast<int>(gadgets_.size())));
        applyFilter();
    }

    void rebuildList()
    {
        const int digits = ws_.isOpen() ? ws_.process().addressDigits() : 12;
        std::vector<Gadget> sorted = gadgets_;
        std::sort(sorted.begin(), sorted.end(), [this](const Gadget& a, const Gadget& b) {
            if (sort_->currentIndex() == 1 && a.length != b.length) return a.length < b.length;
            return a.address < b.address;
        });
        std::unordered_set<std::string> seen;
        list_->setUpdatesEnabled(false);
        list_->clear();
        for (const Gadget& g : sorted) {
            if (unique_->isChecked() && !seen.insert(g.text.toStdString()).second) continue;
            auto* it = new QTreeWidgetItem(list_, {QStringLiteral("0x%1").arg(g.address, digits, 16, QLatin1Char('0')), g.text});
            it->setData(0, Qt::UserRole, QVariant::fromValue<qulonglong>(g.address));
        }
        list_->setUpdatesEnabled(true);
        applyFilter();
    }

    std::vector<uint8_t> badBytes() const
    {
        std::vector<uint8_t> bad;
        const QStringList parts = bad_->text().split(QRegularExpression(QStringLiteral("[\\s,]+")), Qt::SkipEmptyParts);
        for (const QString& p : parts) {
            bool ok = false;
            const uint v = p.toUInt(&ok, 16);
            if (ok && v <= 0xFF) bad.push_back(static_cast<uint8_t>(v));
        }
        return bad;
    }

    bool addressHasBadByte(uint64_t a, const std::vector<uint8_t>& bad) const
    {
        for (int i = 0; i < 8; ++i) {
            const uint8_t byte = static_cast<uint8_t>(a >> (i * 8));
            if (byte == 0 && a >> (i * 8) == 0 && i > 0) break; // octets de poids fort nuls : ignorés
            for (uint8_t bb : bad)
                if (byte == bb) return true;
        }
        return false;
    }

    void applyFilter()
    {
        const QString needle = filter_->text().trimmed();
        const auto bad = badBytes();
        int shown = 0;
        for (int i = 0; i < list_->topLevelItemCount(); ++i) {
            QTreeWidgetItem* it = list_->topLevelItem(i);
            const bool textOk = needle.isEmpty() || it->text(1).contains(needle, Qt::CaseInsensitive);
            const bool addrOk = bad.empty() || !addressHasBadByte(it->data(0, Qt::UserRole).toULongLong(), bad);
            const bool show = textOk && addrOk;
            it->setHidden(!show);
            if (show) ++shown;
        }
        if (!gadgets_.empty())
            status_->setText(tr("%1 affiché(s) sur %n.", nullptr, static_cast<int>(gadgets_.size())).arg(shown));
    }

    void exportPython()
    {
        const int digits = ws_.isOpen() ? ws_.process().addressDigits() : 12;
        QString out = QStringLiteral("gadgets = {\n");
        for (int i = 0; i < list_->topLevelItemCount(); ++i) {
            QTreeWidgetItem* it = list_->topLevelItem(i);
            if (it->isHidden()) continue;
            out += QStringLiteral("    0x%1: %2,  # %3\n")
                       .arg(it->data(0, Qt::UserRole).toULongLong(), digits, 16, QLatin1Char('0'))
                       .arg(0)
                       .arg(it->text(1));
        }
        out += QStringLiteral("}\n");
        QApplication::clipboard()->setText(out);
        status_->setText(tr("Gadgets visibles copiés au format Python."));
    }

    Workspace& ws_;
    QComboBox* module_ = nullptr;
    QCheckBox* syscalls_ = nullptr;
    QCheckBox* jop_ = nullptr;
    QPushButton* scanB_ = nullptr;
    QPushButton* exportB_ = nullptr;
    QLineEdit* filter_ = nullptr;
    QLineEdit* bad_ = nullptr;
    QComboBox* sort_ = nullptr;
    QCheckBox* unique_ = nullptr;
    QLabel* status_ = nullptr;
    QTreeWidget* list_ = nullptr;
    std::vector<Gadget> gadgets_;
    QThread* thread_ = nullptr;
    Search* search_ = nullptr;
    bool scanning_ = false;
};

} // namespace

class GadgetsPlugin : public QObject, public DollyDbgPlugin {
    Q_OBJECT
    Q_PLUGIN_METADATA(IID DollyDbgPlugin_iid)
    Q_INTERFACES(DollyDbgPlugin)

public:
    QString name() const override { return QStringLiteral("Gadgets ROP"); }
    QString description() const override { return QStringLiteral("Cherche les gadgets ROP du code exécutable."); }
    void registerTools() override
    {
        tools::add({QStringLiteral("gadgets"), QObject::tr("Gadgets ROP"), QStringLiteral("search"),
                    QObject::tr("Greffons"), [](Workspace& ws) { return new GadgetTool(ws); }});
    }
};

#include "gadgets.moc"
