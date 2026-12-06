// Greffon : fiche de sécurité d'un module (façon checksec).
//
// Lit les en-têtes du module choisi (dans la mémoire du processus) et montre ses protections : PIE/ASLR,
// NX/DEP, RELRO, canari de pile, FORTIFY, CET (ELF) ; ASLR, DEP, CFG, SafeSEH, haute entropie (PE). Liste
// aussi les segments mappés du module avec leurs droits (R/W/X) et leur entropie, pour repérer une partie
// chiffrée ou compressée. Un clic sur un segment l'ouvre dans la vue hexa.
#include "dollydbgplugin.h"
#include "process.hpp"
#include "symbols.hpp"
#include "workspace.h"

#include <QComboBox>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {

// Entropie de Shannon (0 à 8 bits/octet) d'un bloc d'octets.
double entropy(const std::vector<uint8_t>& data)
{
    if (data.empty()) return 0.0;
    std::array<uint64_t, 256> count{};
    for (uint8_t b : data) ++count[b];
    double e = 0.0;
    const double n = static_cast<double>(data.size());
    for (uint64_t c : count) {
        if (!c) continue;
        const double p = static_cast<double>(c) / n;
        e -= p * std::log2(p);
    }
    return e;
}

struct Check {
    QString name;
    QString value;
    int verdict = 0; // 1 bon, -1 mauvais, 0 neutre
};

class ChecksecTool : public QWidget {
public:
    explicit ChecksecTool(Workspace& ws) : ws_(ws)
    {
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(8, 8, 8, 8);
        module_ = new QComboBox;
        lay->addWidget(module_);
        type_ = new QLabel;
        type_->setTextInteractionFlags(Qt::TextSelectableByMouse);
        lay->addWidget(type_);

        tree_ = new QTreeWidget;
        tree_->setColumnCount(2);
        tree_->setHeaderLabels({tr("Protection"), tr("État")});
        tree_->setRootIsDecorated(false);
        tree_->setAlternatingRowColors(true);
        tree_->header()->setStretchLastSection(true);
        lay->addWidget(tree_, 1);

        segments_ = new QTreeWidget;
        segments_->setColumnCount(4);
        segments_->setHeaderLabels({tr("Segment"), tr("Droits"), tr("Taille"), tr("Entropie")});
        segments_->setRootIsDecorated(false);
        segments_->setAlternatingRowColors(true);
        lay->addWidget(segments_, 1);

        connect(module_, &QComboBox::currentIndexChanged, this, [this] { analyze(); });
        connect(segments_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* it) {
            bool ok = false;
            const qulonglong a = it->data(0, Qt::UserRole).toULongLong(&ok);
            if (ok) emit ws_.dataRequested(a);
        });
        connect(&ws_, &Workspace::processChanged, this, [this] { fillModules(); });
        fillModules();
    }

private:
    void fillModules()
    {
        module_->clear();
        if (!ws_.isOpen()) {
            type_->setText(tr("Aucun processus ouvert."));
            tree_->clear();
            segments_->clear();
            return;
        }
        for (const auto& m : ws_.process().modules())
            module_->addItem(QString::fromStdString(m.name), QVariant::fromValue<qulonglong>(m.base));
        analyze();
    }

    std::vector<uint8_t> read(uint64_t address, size_t size)
    {
        std::vector<uint8_t> buf(size);
        const size_t n = ws_.process().read(address, buf.data(), size);
        buf.resize(n);
        return buf;
    }

    template <class T> T at(const std::vector<uint8_t>& b, size_t off, T def = T{})
    {
        T v = def;
        if (off + sizeof(T) <= b.size()) std::memcpy(&v, b.data() + off, sizeof(T));
        return v;
    }

    void analyze()
    {
        tree_->clear();
        segments_->clear();
        if (module_->count() == 0 || !ws_.isOpen()) return;
        const uint64_t base = module_->currentData().toULongLong();

        auto head = read(base, 4096);
        std::vector<Check> checks;
        if (head.size() >= 4 && std::memcmp(head.data(), "\x7F""ELF", 4) == 0)
            checks = analyzeElf(base, head);
        else if (head.size() >= 2 && head[0] == 'M' && head[1] == 'Z')
            checks = analyzePe(base, head);
        else {
            type_->setText(tr("Format inconnu (ni ELF ni PE)."));
            fillSegments(base);
            return;
        }
        for (const Check& c : checks) {
            auto* it = new QTreeWidgetItem(tree_, {c.name, c.value});
            if (c.verdict > 0) it->setForeground(1, QColor(0x8A, 0xC7, 0x6A));
            else if (c.verdict < 0) it->setForeground(1, QColor(0xE0, 0x6C, 0x75));
        }
        fillSegments(base);
    }

    // ------------------------------------------------------------------ ELF
    std::vector<Check> analyzeElf(uint64_t base, const std::vector<uint8_t>& h)
    {
        const bool is64 = h[4] == 2;
        const uint16_t etype = at<uint16_t>(h, 16);
        type_->setText(tr("ELF %1 bits, type %2").arg(is64 ? 64 : 32).arg(etype));

        // Parcours des segments de programme (Phdr) pour NX, RELRO, propriété GNU.
        bool gnuStack = false, nx = true, relro = false, bindNow = false, cet = false;
        if (is64) {
            const uint64_t phoff = at<uint64_t>(h, 32);
            const uint16_t phentsize = at<uint16_t>(h, 54);
            const uint16_t phnum = at<uint16_t>(h, 56);
            auto ph = read(base + phoff, static_cast<size_t>(phentsize) * phnum);
            for (uint16_t i = 0; i < phnum; ++i) {
                const size_t o = static_cast<size_t>(i) * phentsize;
                const uint32_t ptype = at<uint32_t>(ph, o);
                const uint32_t flags = at<uint32_t>(ph, o + 4);
                if (ptype == 0x6474E551) { // PT_GNU_STACK
                    gnuStack = true;
                    nx = (flags & 1) == 0; // pas exécutable
                } else if (ptype == 0x6474E552) { // PT_GNU_RELRO
                    relro = true;
                } else if (ptype == 0x6474E553) { // PT_GNU_PROPERTY
                    cet = hasCet(base, at<uint64_t>(ph, o + 8), at<uint64_t>(ph, o + 32));
                } else if (ptype == 2) { // PT_DYNAMIC → chercher DT_BIND_NOW / DF_BIND_NOW
                    bindNow = dynamicBindNow(base, at<uint64_t>(ph, o + 16), at<uint64_t>(ph, o + 40));
                }
            }
        }

        std::vector<Check> c;
        const bool pie = etype == 3; // ET_DYN
        c.push_back({tr("PIE / ASLR"), pie ? tr("oui (ET_DYN)") : tr("non (ET_EXEC)"), pie ? 1 : -1});
        c.push_back({tr("NX (pile non exécutable)"), gnuStack ? (nx ? tr("oui") : tr("NON — pile exécutable")) : tr("inconnu"),
                     gnuStack ? (nx ? 1 : -1) : 0});
        c.push_back({tr("RELRO"), relro ? (bindNow ? tr("complet") : tr("partiel")) : tr("aucun"),
                     relro ? (bindNow ? 1 : 0) : -1});
        const bool canary = ws_.symbols()->addressOf("__stack_chk_fail").has_value();
        c.push_back({tr("Canari de pile"), canary ? tr("oui") : tr("non détecté"), canary ? 1 : -1});
        const bool fortify = ws_.symbols()->addressOf("__memcpy_chk").has_value()
                             || ws_.symbols()->addressOf("__printf_chk").has_value()
                             || ws_.symbols()->addressOf("__sprintf_chk").has_value();
        c.push_back({tr("FORTIFY_SOURCE"), fortify ? tr("oui") : tr("non détecté"), fortify ? 1 : 0});
        c.push_back({tr("CET / IBT (shadow stack)"), cet ? tr("oui") : tr("non"), cet ? 1 : 0});
        return c;
    }

    bool hasCet(uint64_t base, uint64_t vaddr, uint64_t filesz)
    {
        // Note GNU_PROPERTY : suite de (type, taille, données). GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002,
        // bits IBT (1) et SHSTK (2).
        if (filesz == 0 || filesz > 4096) return false;
        auto d = read(base + vaddr, static_cast<size_t>(filesz));
        size_t o = 0;
        // En-tête de note : namesz, descsz, type, nom "GNU\0".
        const uint32_t namesz = at<uint32_t>(d, 0);
        const uint32_t descsz = at<uint32_t>(d, 4);
        o = 12 + ((namesz + 3) & ~3u);
        const size_t descEnd = o + descsz;
        while (o + 8 <= d.size() && o + 8 <= descEnd) {
            const uint32_t prType = at<uint32_t>(d, o);
            const uint32_t prSize = at<uint32_t>(d, o + 4);
            if (prType == 0xC0000002u && prSize >= 4) return (at<uint32_t>(d, o + 8) & 3u) != 0;
            o += 8 + ((prSize + 7) & ~7u);
        }
        return false;
    }

    bool dynamicBindNow(uint64_t base, uint64_t vaddr, uint64_t memsz)
    {
        if (memsz == 0 || memsz > 64 * 1024) return false;
        auto d = read(base + vaddr, static_cast<size_t>(memsz));
        for (size_t o = 0; o + 16 <= d.size(); o += 16) {
            const int64_t tag = static_cast<int64_t>(at<uint64_t>(d, o));
            const uint64_t val = at<uint64_t>(d, o + 8);
            if (tag == 0) break;            // DT_NULL
            if (tag == 24) return true;     // DT_BIND_NOW
            if (tag == 30 && (val & 8)) return true;  // DT_FLAGS, DF_BIND_NOW
            if (tag == 0x6FFFFFFB && (val & 1)) return true; // DT_FLAGS_1, DF_1_NOW
        }
        return false;
    }

    // ------------------------------------------------------------------ PE
    std::vector<Check> analyzePe(uint64_t base, const std::vector<uint8_t>& h)
    {
        const uint32_t peoff = at<uint32_t>(h, 0x3C);
        auto pe = read(base + peoff, 512);
        const uint16_t machine = at<uint16_t>(pe, 4);
        const bool is64 = machine == 0x8664;
        const uint16_t optMagic = at<uint16_t>(pe, 24);
        type_->setText(tr("PE %1 (machine 0x%2)").arg(is64 ? QStringLiteral("64 bits") : QStringLiteral("32 bits")).arg(machine, 0, 16));
        // DllCharacteristics : décalage 24 + 70 (PE32+) ou 24 + 70 (identique pour les deux ici).
        const size_t dllCharOff = 24 + (optMagic == 0x20B ? 70 : 70);
        const uint16_t dc = at<uint16_t>(pe, dllCharOff);

        std::vector<Check> c;
        const bool aslr = dc & 0x0040;      // DYNAMIC_BASE
        const bool highEntropy = dc & 0x0020; // HIGH_ENTROPY_VA
        const bool dep = dc & 0x0100;        // NX_COMPAT
        const bool cfg = dc & 0x4000;        // GUARD_CF
        const bool noSeh = dc & 0x0400;      // NO_SEH
        const bool integrity = dc & 0x0080;  // FORCE_INTEGRITY
        c.push_back({tr("ASLR (base dynamique)"), aslr ? tr("oui") : tr("non"), aslr ? 1 : -1});
        c.push_back({tr("Haute entropie (ASLR 64 bits)"), highEntropy ? tr("oui") : tr("non"), highEntropy ? 1 : 0});
        c.push_back({tr("DEP / NX"), dep ? tr("oui") : tr("non"), dep ? 1 : -1});
        c.push_back({tr("Control Flow Guard"), cfg ? tr("oui") : tr("non"), cfg ? 1 : 0});
        c.push_back({tr("SEH"), noSeh ? tr("désactivé (NO_SEH)") : tr("présent"), noSeh ? 1 : 0});
        c.push_back({tr("Signature forcée"), integrity ? tr("oui") : tr("non"), integrity ? 1 : 0});
        return c;
    }

    // ------------------------------------------------------------------ segments
    void fillSegments(uint64_t base)
    {
        auto mod = ws_.process().moduleAt(base);
        if (!mod) return;
        for (const auto& r : ws_.process().regions()) {
            if (r.base < mod->base || r.base >= mod->end()) continue;
            QString perms;
            perms += r.readable ? 'r' : '-';
            perms += r.writable ? 'w' : '-';
            perms += r.executable ? 'x' : '-';
            // Entropie sur au plus 256 Kio du segment.
            const size_t cap = static_cast<size_t>(std::min<uint64_t>(r.size, 256 * 1024));
            double e = 0.0;
            if (r.readable && cap) e = entropy(read(r.base, cap));
            auto* it = new QTreeWidgetItem(segments_,
                {QStringLiteral("0x%1").arg(r.base, 0, 16), perms,
                 QStringLiteral("0x%1").arg(r.size, 0, 16), e ? QString::number(e, 'f', 2) : QString()});
            it->setData(0, Qt::UserRole, QVariant::fromValue<qulonglong>(r.base));
            // Segment exécutable et inscriptible : rare et suspect ; entropie élevée : peut-être compressé.
            if (r.writable && r.executable) it->setForeground(1, QColor(0xE0, 0x6C, 0x75));
            if (e > 7.2) it->setForeground(3, QColor(0xE5, 0xC0, 0x7B));
        }
    }

    Workspace& ws_;
    QComboBox* module_ = nullptr;
    QLabel* type_ = nullptr;
    QTreeWidget* tree_ = nullptr;
    QTreeWidget* segments_ = nullptr;
};

} // namespace

class ChecksecPlugin : public QObject, public DollyDbgPlugin {
    Q_OBJECT
    Q_PLUGIN_METADATA(IID DollyDbgPlugin_iid)
    Q_INTERFACES(DollyDbgPlugin)

public:
    QString name() const override { return QStringLiteral("Fiche de sécurité"); }
    QString description() const override { return QStringLiteral("Protections d'un module (PIE, NX, RELRO, ASLR, DEP, CFG…)."); }
    void registerTools() override
    {
        tools::add({QStringLiteral("checksec"), QObject::tr("Sécurité du binaire"), QStringLiteral("info"),
                    QObject::tr("Greffons"), [](Workspace& ws) { return new ChecksecTool(ws); }});
    }
};

#include "checksec.moc"
