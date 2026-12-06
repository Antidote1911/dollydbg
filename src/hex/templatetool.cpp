// Outil « Modèles » : éditeur du langage de modèles (010 Editor / ImHex), exemples, exécution sur le
// document actif et arbre des champs (sélection dans l'éditeur, modification des valeurs).
#include "expression.hpp"
#include "hexeditor.h"
#include "hexpattern.hpp"
#include "hextools.h"
#include "i18n.hpp"
#include "icons.h"
#include "process.hpp"
#include "style.h"
#include "workspace.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFile>
#include <QFileDialog>
#include <functional>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSettings>
#include <QShortcut>
#include <QSplitter>
#include <QSyntaxHighlighter>
#include <QTextBlock>
#include <QTimer>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>

using namespace hex;

namespace {

struct Example {
    QString title;
    const char* text;
};

const Example* examples(int& count)
{
    static const Example list[] = {
        {QObject::tr("ELF 64 bits (en-têtes)"), R"(// En-tête ELF 64 bits, en-têtes de programme et de sections.
enum Class : u8 { ELF32 = 1, ELF64 = 2 };
enum Data : u8 { LSB = 1, MSB = 2 };
enum Type : u16 { NONE, REL, EXEC, DYN, CORE };
enum Machine : u16 { X86 = 3, ARM = 40, X86_64 = 62, AARCH64 = 183, RISCV = 243 };
enum SegmentType : u32 { NULL_ = 0, LOAD, DYNAMIC, INTERP, NOTE, SHLIB, PHDR, TLS };

struct Ident {
    char magic[4];
    Class cls;
    Data data;
    u8 version;
    u8 osabi;
    u8 abiversion;
    padding[7];
};

struct ProgramHeader {
    SegmentType type;
    u32 flags;
    u64 offset;
    u64 vaddr;
    u64 paddr;
    u64 filesz;
    u64 memsz;
    u64 align;
};

struct SectionHeader {
    u32 name;
    u32 type;
    u64 flags;
    u64 addr;
    u64 offset;
    u64 size;
    u32 link;
    u32 info;
    u64 addralign;
    u64 entsize;
};

struct Elf64 {
    Ident ident;
    Type type;
    Machine machine;
    u32 version;
    u64 entry [[color("E68A35"), comment("point d'entrée")]];
    u64 phoff;
    u64 shoff;
    u32 flags;
    u16 ehsize;
    u16 phentsize;
    u16 phnum;
    u16 shentsize;
    u16 shnum;
    u16 shstrndx;
};

Elf64 header @ 0;
ProgramHeader programs[header.phnum] @ header.phoff;
SectionHeader sections[header.shnum] @ header.shoff;
)"},
        {QObject::tr("PE (en-têtes Windows)"), R"(// En-têtes d'un exécutable Windows (PE32 et PE32+).
struct DosHeader {
    char magic[2];
    u16 cblp; u16 cp; u16 crlc; u16 cparhdr; u16 minalloc; u16 maxalloc;
    u16 ss; u16 sp; u16 csum; u16 ip; u16 cs; u16 lfarlc; u16 ovno;
    u16 res[4];
    u16 oemid; u16 oeminfo;
    u16 res2[10];
    u32 lfanew [[color("E68A35")]];
};

enum Machine : u16 { I386 = 0x14C, AMD64 = 0x8664, ARM64 = 0xAA64 };

struct FileHeader {
    Machine machine;
    u16 sections;
    u32 timestamp;
    u32 symbols;
    u32 symbolCount;
    u16 optionalSize;
    u16 characteristics;
};

struct DataDirectory { u32 rva; u32 size; };

struct Optional {
    u16 magic [[comment("0x10B : PE32, 0x20B : PE32+")]];
    u8 linkerMajor; u8 linkerMinor;
    u32 codeSize; u32 initSize; u32 uninitSize;
    u32 entry [[color("E68A35")]];
    u32 codeBase;
    if (magic == 0x10B) { u32 dataBase; u32 imageBase; } else { u64 imageBase; }
    u32 sectionAlign; u32 fileAlign;
    u16 osMajor; u16 osMinor; u16 imgMajor; u16 imgMinor; u16 subMajor; u16 subMinor;
    u32 win32Version; u32 imageSize; u32 headersSize; u32 checksum;
    u16 subsystem; u16 dllCharacteristics;
    if (magic == 0x10B) { u32 stackReserve; u32 stackCommit; u32 heapReserve; u32 heapCommit; }
    else { u64 stackReserve; u64 stackCommit; u64 heapReserve; u64 heapCommit; }
    u32 loaderFlags;
    u32 rvaCount;
    DataDirectory directories[rvaCount];
};

struct Section {
    char name[8];
    u32 virtualSize; u32 virtualAddress; u32 rawSize; u32 rawPointer;
    u32 relocPointer; u32 linePointer; u16 relocCount; u16 lineCount;
    u32 characteristics;
};

DosHeader dos @ 0;
char signature[4] @ dos.lfanew;
FileHeader file @ dos.lfanew + 4;
Optional optional @ dos.lfanew + 24;
Section sections[file.sections] @ dos.lfanew + 24 + file.optionalSize;
)"},
        {QObject::tr("PNG (morceaux)"), R"(// Image PNG : signature puis morceaux (gros-boutiste).
#pragma endian big

enum ColorType : u8 { Gray = 0, RGB = 2, Palette = 3, GrayAlpha = 4, RGBA = 6 };

struct Chunk {
    u32 length;
    char type[4] [[color("E68A35")]];
    if (type == "IHDR") {
        u32 width; u32 height; u8 depth; ColorType colorType;
        u8 compression; u8 filter; u8 interlace;
    } else if (type == "tEXt") {
        char text[length];
    } else {
        u8 data[length];
    }
    u32 crc;
};

u8 signature[8];
while (!eof()) { Chunk chunk; }
)"},
        {QObject::tr("BMP (image)"), R"(// Image BMP Windows.
#pragma endian little

struct FileHeader { char magic[2]; u32 size; u16 reserved1; u16 reserved2; u32 dataOffset; };
struct InfoHeader {
    u32 size; i32 width; i32 height; u16 planes; u16 bpp; u32 compression;
    u32 imageSize; i32 xppm; i32 yppm; u32 colorsUsed; u32 colorsImportant;
};

FileHeader file;
InfoHeader info;
if (info.bpp <= 8) { u32 palette[info.colorsUsed ? info.colorsUsed : 1 << info.bpp]; }
u8 pixels[size() - file.dataOffset] @ file.dataOffset;
)"},
        {QObject::tr("WAV (audio)"), R"(// Son WAV (RIFF).
#pragma endian little

enum Format : u16 { PCM = 1, Float = 3, ALaw = 6, MuLaw = 7, Extensible = 0xFFFE };
struct Fmt { Format format; u16 channels; u32 sampleRate; u32 byteRate; u16 blockAlign; u16 bitsPerSample; };

struct Chunk {
    char id[4] [[color("E68A35")]];
    u32 size;
    if (id == "fmt ") { Fmt fmt; padding[size - 16]; }
    else { u8 data[size]; }
    padding[size & 1];
};

char riff[4];
u32 size;
char wave[4];
while (!eof()) { Chunk chunk; }
)"},
        {QObject::tr("Structure d'un jeu (mémoire)"), R"(// Exemple : personnage d'un jeu, appliqué à son adresse en mémoire
// (« Appliquer à » : adresse ou expression, par exemple [chenille-neon+13EE78]).
struct Vec3 { float x; float y; float z; };

struct Player {
    u64 vtable [[comment("table virtuelle")]];
    i32 health [[color("E06C75")]];
    i32 maxHealth;
    float mana;
    Vec3 position;
    char name[16];
};

Player player @ 0;
)"},
    };
    count = static_cast<int>(sizeof list / sizeof list[0]);
    return list;
}

const char* kDefaultTemplate = R"(// Modèle de données : décrit les octets à partir du début (fichier) ou de l'adresse choisie (mémoire).
// Types : u8 u16 u24 u32 u64, i8…i64, float, double, char, bool (be / le devant : boutisme),
//         noms de 010 Editor (uchar, ushort, uint, DWORD…).
// struct, union, enum Nom : type { … }, bitfield Nom { champ : bits; }, typedef, using.
// Tableaux : u8 data[taille]; char nom[]; (terminé par zéro). Placement : Type nom @ position;
// Conditions et boucles : if (…) { … } else { … }, while (…) { … }. $ : position courante.
// Fonctions : size(), eof(), sizeof(), addressof(), read_u32(pos), parent.champ.
// Attributs : [[color("E68A35"), name("…"), comment("…"), hidden]].

struct Header {
    char magic[4];
    u32 version;
    u32 count;
};

Header header @ 0;
)";

// Modèles fournis, dans la langue de l'interface : les commentaires (« // … » et comment("…")) passent par la
// table de traduction ; le code du modèle ne change pas. scripts/check_i18n.py vérifie qu'ils sont traduits.
QString localizeTemplate(const char* text, bool english = cm::language() == cm::Lang::English)
{
    const QString src = QString::fromUtf8(text);
    if (!english) return src;
    auto tr8 = [](const QString& fr) {
        const QByteArray u = fr.toUtf8();
        const char* en = cm::englishFor(std::string_view(u.constData(), static_cast<size_t>(u.size())));
        return en ? QString::fromUtf8(en) : fr;
    };
    static const QRegularExpression lineCmt(QStringLiteral(R"re(//\s?(.*)$)re"));
    static const QRegularExpression attrCmt(QStringLiteral(R"re(comment\("([^"]*)"\))re"));
    QStringList lines = src.split(QLatin1Char('\n'));
    for (QString& line : lines) {
        // Attributs d'abord : un commentaire de ligne peut citer comment("…").
        const int slash = line.indexOf(QStringLiteral("//"));
        QString code = slash >= 0 ? line.left(slash) : line;
        QString tail = slash >= 0 ? line.mid(slash) : QString();
        for (auto it = attrCmt.globalMatch(code); it.hasNext();) {
            const auto m = it.next();
            code.replace(m.capturedStart(1), m.capturedLength(1), tr8(m.captured(1)));
            break; // un seul attribut comment par ligne dans les modèles fournis
        }
        if (!tail.isEmpty()) {
            const auto m = lineCmt.match(tail);
            if (m.hasMatch() && !m.captured(1).trimmed().isEmpty())
                tail = tail.left(m.capturedStart(1)) + tr8(m.captured(1));
        }
        line = code + tail;
    }
    return lines.join(QLatin1Char('\n'));
}

// Modèle par défaut en anglais, quelle que soit la langue courante (pour reconnaître un texte non modifié).
QString defaultInEnglish() { return localizeTemplate(kDefaultTemplate, true); }

// Coloration syntaxique du langage de modèles.
class TemplateHighlighter : public QSyntaxHighlighter {
public:
    explicit TemplateHighlighter(QTextDocument* d) : QSyntaxHighlighter(d)
    {
        auto fmt = [](const QColor& c, bool bold = false) {
            QTextCharFormat f;
            f.setForeground(c);
            if (bold) f.setFontWeight(QFont::Bold);
            return f;
        };
        rules_ = {
            {QRegularExpression(R"(\b(struct|union|enum|bitfield|typedef|using|if|else|while|padding|parent|sizeof|addressof|le|be|true|false|unsigned|signed)\b)"),
             fmt(theme::code::Call, true)},
            {QRegularExpression(R"(\b([ui](8|16|24|32|48|64)|s(8|16|32|64)|u?int(8|16|32|64)?(_t)?|float|double|half|f16|f32|f64|char|wchar_t|char16|bool|u?char|u?byte|u?short|u?long|u?quad|DWORD|WORD|BYTE|QWORD)\b)"),
             fmt(theme::code::Patch)},
            {QRegularExpression(R"(\b(0x[0-9A-Fa-f']+|0b[01']+|\d[\d']*(\.\d+)?)\b)"), fmt(theme::code::Address)},
            {QRegularExpression(R"(#\w+.*$)"), fmt(theme::TextDim)},
            {QRegularExpression(R"("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')"), fmt(theme::Accent)},
            {QRegularExpression(R"(\[\[.*?\]\])"), fmt(theme::TextDim)},
            {QRegularExpression(R"(//.*$)"), fmt(theme::Comment)},
        };
        comment_ = fmt(theme::Comment);
    }

protected:
    void highlightBlock(const QString& text) override
    {
        for (const auto& [re, f] : rules_)
            for (auto it = re.globalMatch(text); it.hasNext();) {
                const auto m = it.next();
                setFormat(static_cast<int>(m.capturedStart()), static_cast<int>(m.capturedLength()), f);
            }
        // Commentaires /* … */ sur plusieurs lignes.
        setCurrentBlockState(0);
        int start = previousBlockState() == 1 ? 0 : static_cast<int>(text.indexOf(QLatin1String("/*")));
        while (start >= 0) {
            const int end = static_cast<int>(text.indexOf(QLatin1String("*/"), start));
            int len;
            if (end < 0) {
                setCurrentBlockState(1);
                len = static_cast<int>(text.length()) - start;
            } else len = end - start + 2;
            setFormat(start, len, comment_);
            start = static_cast<int>(text.indexOf(QLatin1String("/*"), start + len));
        }
    }

private:
    std::vector<std::pair<QRegularExpression, QTextCharFormat>> rules_;
    QTextCharFormat comment_;
};

enum Roles { NodeRole = Qt::UserRole, LoadedRole };

QJsonObject exportNodeJson(const tpl::Node& n)
{
    QJsonObject o;
    o[QStringLiteral("name")] = QString::fromStdString(n.name);
    o[QStringLiteral("type")] = QString::fromStdString(n.type);
    o[QStringLiteral("value")] = QString::fromStdString(n.value);
    o[QStringLiteral("offset")] = QString::number(n.offset);
    o[QStringLiteral("size")] = QString::number(n.size);
    o[QStringLiteral("comment")] = QString::fromStdString(n.comment);
    QJsonArray children;
    for (const auto& child : n.children) children.append(exportNodeJson(*child));
    if (!children.isEmpty()) o[QStringLiteral("children")] = children;
    return o;
}

class TemplatesTool : public QWidget {
public:
    explicit TemplatesTool(Workspace& ws) : ws_(ws), hub_(HexHub::of(ws))
    {
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);
        auto* stripW = new QWidget;
        stripW->setObjectName("ToolBarStrip");
        stripW->setAttribute(Qt::WA_StyledBackground);
        auto* bar = new QHBoxLayout(stripW);
        bar->setContentsMargins(6, 4, 6, 4);
        bar->setSpacing(4);
        examples_ = new QComboBox;
        examples_->addItem(tr("Exemples…"));
        int n = 0;
        const Example* ex = examples(n);
        for (int i = 0; i < n; ++i) examples_->addItem(ex[i].title);
        auto* openB = new QToolButton;
        openB->setIcon(icon("open"));
        openB->setToolTip(tr("Ouvrir un modèle…"));
        openB->setAutoRaise(true);
        auto* saveB = new QToolButton;
        saveB->setIcon(icon("save"));
        saveB->setToolTip(tr("Enregistrer le modèle…"));
        saveB->setAutoRaise(true);
        auto* jsonB = new QToolButton;
        jsonB->setIcon(icon("copy"));
        jsonB->setToolTip(tr("Exporter l'arbre en JSON…"));
        jsonB->setAutoRaise(true);
        auto* csvB = new QToolButton;
        csvB->setIcon(icon("copy"));
        csvB->setToolTip(tr("Exporter l'arbre en CSV…"));
        csvB->setAutoRaise(true);
        base_ = new QLineEdit;
        base_->setClearButtonEnabled(true);
        base_->setPlaceholderText(tr("Appliquer à : vide = début du fichier / curseur en mémoire"));
        base_->setToolTip(tr("Position de départ du modèle : décalage hexa (fichier) ou expression d'adresse (mémoire)."));
        auto_ = new QCheckBox(tr("Auto"));
        auto_->setToolTip(tr("Relancer le modèle à chaque modification du texte ou des octets."));
        auto* runB = new QPushButton(icon("run"), tr("Exécuter"));
        runB->setToolTip(tr("Exécuter le modèle sur le document actif (F5 dans l'éditeur du modèle)"));
        auto* clearB = new QToolButton;
        clearB->setIcon(icon("close"));
        clearB->setToolTip(tr("Retirer le modèle du document"));
        clearB->setAutoRaise(true);
        bar->addWidget(examples_, 1);
        bar->addWidget(openB);
        bar->addWidget(saveB);
        bar->addWidget(jsonB);
        bar->addWidget(csvB);
        bar->addWidget(auto_);
        bar->addWidget(runB);
        bar->addWidget(clearB);
        lay->addWidget(stripW);
        // Deuxième ligne : position de départ.
        auto* baseW = new QWidget;
        baseW->setObjectName("ToolBarStrip");
        baseW->setAttribute(Qt::WA_StyledBackground);
        auto* baseRow = new QHBoxLayout(baseW);
        baseRow->setContentsMargins(6, 0, 6, 4);
        baseRow->addWidget(base_, 1);
        lay->addWidget(baseW);

        auto* split = new QSplitter(Qt::Vertical);
        code_ = new QPlainTextEdit;
        code_->setFont(monospaceFont());
        code_->setLineWrapMode(QPlainTextEdit::NoWrap);
        code_->setTabStopDistance(4 * code_->fontMetrics().horizontalAdvance(' '));
        new TemplateHighlighter(code_->document());
        // Texte jamais modifié (modèle par défaut d'une langue ou de l'autre) : celui de la langue courante.
        QString text = QSettings().value("hex/templateText").toString();
        if (text.isEmpty() || text == QString::fromUtf8(kDefaultTemplate) || text == defaultInEnglish()) text = localizeTemplate(kDefaultTemplate);
        code_->setPlainText(text);
        split->addWidget(code_);
        auto* bottom = new QWidget;
        auto* bl = new QVBoxLayout(bottom);
        bl->setContentsMargins(0, 0, 0, 0);
        bl->setSpacing(0);
        status_ = new QLabel;
        status_->setContentsMargins(8, 3, 8, 3);
        status_->setWordWrap(true);
        bl->addWidget(status_);
        tree_ = new QTreeWidget;
        tree_->setHeaderLabels({tr("Nom"), tr("Type"), tr("Valeur"), tr("Position"), tr("Taille"), tr("Commentaire")});
        tree_->setUniformRowHeights(true);
        tree_->header()->resizeSection(0, 200);
        tree_->header()->resizeSection(1, 110);
        tree_->header()->resizeSection(2, 220);
        tree_->header()->resizeSection(3, 130);
        tree_->header()->resizeSection(4, 60);
        tree_->setToolTip(tr("Clic : sélectionne le champ dans l'éditeur. Double-clic sur la valeur d'un champ simple : la modifier."));
        bl->addWidget(tree_, 1);
        split->addWidget(bottom);
        split->setStretchFactor(0, 1);
        split->setStretchFactor(1, 1);
        lay->addWidget(split, 1);

        textTimer_ = new QTimer(this);
        textTimer_->setSingleShot(true);
        textTimer_->setInterval(700);
        connect(textTimer_, &QTimer::timeout, this, [this] {
            if (auto_->isChecked()) run();
        });
        connect(code_, &QPlainTextEdit::textChanged, this, [this] {
            QSettings().setValue("hex/templateText", code_->toPlainText());
            if (auto_->isChecked()) textTimer_->start();
        });
        connect(runB, &QPushButton::clicked, this, &TemplatesTool::run);
        auto* f5 = new QShortcut(QKeySequence(Qt::Key_F5), code_, nullptr, nullptr, Qt::WidgetShortcut);
        connect(f5, &QShortcut::activated, this, &TemplatesTool::run);
        connect(base_, &QLineEdit::returnPressed, this, &TemplatesTool::run);
        connect(clearB, &QToolButton::clicked, this, [this] {
            if (HexEditor* e = hub_->active()) e->document()->setTemplate(nullptr);
            showResult();
        });
        connect(examples_, &QComboBox::activated, this, [this](int i) {
            if (i <= 0) return;
            int count = 0;
            const Example* ex = examples(count);
            code_->setPlainText(localizeTemplate(ex[i - 1].text));
            examples_->setCurrentIndex(0);
            run();
        });
        connect(openB, &QToolButton::clicked, this, [this] {
            const QString p = QFileDialog::getOpenFileName(this, tr("Ouvrir un modèle"), QString(), tr("Modèles (*.hexpat *.bt *.txt);;Tous les fichiers (*)"));
            if (p.isEmpty()) return;
            QFile f(p);
            if (f.open(QIODevice::ReadOnly)) code_->setPlainText(QString::fromUtf8(f.readAll()));
        });
        connect(saveB, &QToolButton::clicked, this, [this] {
            const QString p = QFileDialog::getSaveFileName(this, tr("Enregistrer le modèle"), QStringLiteral("modele.hexpat"),
                                                           tr("Modèles (*.hexpat *.bt *.txt)"));
            if (p.isEmpty()) return;
            QFile f(p);
            if (!f.open(QIODevice::WriteOnly) || f.write(code_->toPlainText().toUtf8()) < 0)
                QMessageBox::warning(this, tr("Enregistrer"), tr("Impossible d'écrire le fichier."));
        });
        connect(jsonB, &QToolButton::clicked, this, [this] { exportTree(true); });
        connect(csvB, &QToolButton::clicked, this, [this] { exportTree(false); });
        connect(tree_, &QTreeWidget::itemExpanded, this, &TemplatesTool::loadChildren);
        connect(tree_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* it) {
            const auto* n = node(it);
            if (n && shownDoc_)
                if (HexEditor* e = hub_->editorFor(shownDoc_)) e->selectRange(n->offset, n->offset + std::max<uint64_t>(1, n->size));
        });
        connect(tree_, &QTreeWidget::itemDoubleClicked, this, &TemplatesTool::editValue);
        connect(hub_, &HexHub::activeChanged, this, &TemplatesTool::showResult);
        connect(hub_, &HexHub::dataChanged, this, [this] {
            if (auto_->isChecked()) textTimer_->start(300);
        });
        showResult();
    }

private:
    const tpl::Node* node(QTreeWidgetItem* it) const
    {
        return it ? reinterpret_cast<const tpl::Node*>(it->data(0, NodeRole).value<quintptr>()) : nullptr;
    }

    std::optional<uint64_t> baseFor(HexEditor* e, QString* error)
    {
        const QString t = base_->text().trimmed();
        if (e->document()->isMemory()) {
            if (t.isEmpty()) return e->cursor();
            std::string err;
            auto a = cm::evaluateAddress(&ws_.process(), t.toStdString(), &err);
            if (!a) *error = QString::fromStdString(err);
            return a;
        }
        if (t.isEmpty()) return 0;
        QString s = t.toLower();
        if (s.startsWith("0x")) s = s.mid(2);
        bool ok = false;
        const uint64_t v = s.startsWith('#') ? s.mid(1).toULongLong(&ok) : s.toULongLong(&ok, 16);
        if (!ok) *error = tr("Décalage invalide.");
        return ok ? std::optional<uint64_t>(v) : std::nullopt;
    }

    void run()
    {
        HexEditor* e = hub_->active();
        if (!e) {
            status_->setText(tr("Aucun document : ouvrez un fichier ou la mémoire d'un processus."));
            return;
        }
        QString err;
        auto base = baseFor(e, &err);
        if (!base) {
            status_->setText(err);
            return;
        }
        auto result = std::make_shared<tpl::Result>(tpl::run(code_->toPlainText().toStdString(), e->document()->source(), *base));
        lastBase_ = *base;
        e->document()->setTemplate(result);
        showResult();
    }

    void showResult()
    {
        tree_->clear();
        QList<QTextEdit::ExtraSelection> marks;
        HexEditor* e = hub_->active();
        shownDoc_ = e ? e->document() : nullptr;
        result_ = shownDoc_ ? shownDoc_->templateResult() : nullptr;
        if (!result_) {
            status_->setText(shownDoc_ ? tr("Aucun modèle appliqué à « %1 ». F5 ou « Exécuter ».").arg(shownDoc_->name())
                                       : tr("Aucun document actif."));
            status_->setStyleSheet(QStringLiteral("color:%1").arg(theme::TextDim.name()));
            code_->setExtraSelections(marks);
            return;
        }
        for (const auto& n : result_->roots) addItem(nullptr, *n);
        if (!result_->error.empty()) {
            status_->setText(tr("Ligne %1 : %2").arg(result_->errorLine).arg(QString::fromStdString(result_->error)));
            status_->setStyleSheet(QStringLiteral("color:%1").arg(theme::Bad.name()));
            // Ligne en erreur surlignée dans le texte du modèle.
            QTextEdit::ExtraSelection sel;
            sel.format.setBackground(QColor(0xe0, 0x5a, 0x50, 0x50));
            sel.format.setProperty(QTextFormat::FullWidthSelection, true);
            sel.cursor = QTextCursor(code_->document()->findBlockByNumber(std::max(0, result_->errorLine - 1)));
            marks << sel;
        } else {
            status_->setText(tr("« %1 » : %n champ(s).", nullptr, static_cast<int>(result_->nodes)).arg(shownDoc_->name()));
            status_->setStyleSheet(QStringLiteral("color:%1").arg(theme::Good.name()));
        }
        code_->setExtraSelections(marks);
        if (tree_->topLevelItemCount() == 1) tree_->topLevelItem(0)->setExpanded(true);
    }

    void addItem(QTreeWidgetItem* parent, const tpl::Node& n)
    {
        auto* it = parent ? new QTreeWidgetItem(parent) : new QTreeWidgetItem(tree_);
        it->setText(0, QString::fromStdString(n.name));
        it->setText(1, QString::fromStdString(n.type));
        it->setText(2, QString::fromStdString(n.value));
        it->setText(3, shownDoc_ && shownDoc_->isMemory() ? QString::fromStdString(cm::hexAddress(n.offset))
                                                          : QStringLiteral("0x%1").arg(n.offset, 0, 16).toUpper().replace("0X", "0x"));
        it->setText(4, QString::number(n.size));
        it->setText(5, QString::fromStdString(n.comment));
        it->setData(0, NodeRole, QVariant::fromValue<quintptr>(reinterpret_cast<quintptr>(&n)));
        it->setFont(2, monospaceFont());
        if (n.color) {
            QPixmap sw(10, 10);
            sw.fill(QColor::fromRgb(n.color));
            it->setIcon(0, QIcon(sw));
        }
        if (n.scalar()) it->setForeground(2, theme::Text);
        // Enfants créés à l'ouverture (tableaux de milliers d'éléments).
        if (!n.children.empty()) {
            it->setData(0, LoadedRole, false);
            new QTreeWidgetItem(it); // indicateur de dépliage
        }
    }

    void loadChildren(QTreeWidgetItem* it)
    {
        if (it->data(0, LoadedRole).toBool() || !node(it)) return;
        it->setData(0, LoadedRole, true);
        qDeleteAll(it->takeChildren());
        for (const auto& c : node(it)->children) addItem(it, *c);
    }

    void exportTree(bool json)
    {
        if (!result_) {
            QMessageBox::information(this, tr("Exporter"), tr("Exécutez d'abord un modèle."));
            return;
        }
        const QString filter = json ? tr("JSON (*.json)") : tr("CSV (*.csv)");
        const QString suffix = json ? QStringLiteral(".json") : QStringLiteral(".csv");
        QString path = QFileDialog::getSaveFileName(this, tr("Exporter l'arbre"), QStringLiteral("modele") + suffix, filter);
        if (path.isEmpty()) return;
        if (!path.endsWith(suffix, Qt::CaseInsensitive)) path += suffix;

        QByteArray data;
        if (json) {
            QJsonArray roots;
            for (const auto& root : result_->roots) roots.append(exportNodeJson(*root));
            QJsonObject document;
            document[QStringLiteral("source")] = shownDoc_ ? shownDoc_->name() : QString();
            document[QStringLiteral("base")] = QString::number(lastBase_);
            document[QStringLiteral("fields")] = roots;
            data = QJsonDocument(document).toJson(QJsonDocument::Indented);
        } else {
            auto csv = [](const QString& value) {
                QString escaped = value;
                escaped.replace(QLatin1Char('"'), QStringLiteral("\"\""));
                return QStringLiteral("\"") + escaped + QStringLiteral("\"");
            };
            QString out = QStringLiteral("depth,name,type,value,offset,size,comment\n");
            std::function<void(const tpl::Node&, int)> append = [&](const tpl::Node& n, int depth) {
                out += QString::number(depth) + QLatin1Char(',') + csv(QString::fromStdString(n.name)) + QLatin1Char(',') +
                       csv(QString::fromStdString(n.type)) + QLatin1Char(',') + csv(QString::fromStdString(n.value)) + QLatin1Char(',') +
                       QString::number(n.offset) + QLatin1Char(',') + QString::number(n.size) + QLatin1Char(',') +
                       csv(QString::fromStdString(n.comment)) + QLatin1Char('\n');
                for (const auto& child : n.children) append(*child, depth + 1);
            };
            for (const auto& root : result_->roots) append(*root, 0);
            data = out.toUtf8();
        }
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly) || file.write(data) != data.size())
            QMessageBox::warning(this, tr("Exporter"), tr("Impossible d'écrire le fichier."));
    }

    void editValue(QTreeWidgetItem* it, int col)
    {
        const tpl::Node* n = node(it);
        if (!n || col != 2 || !n->scalar() || n->kind == tpl::Node::Kind::String || n->kind == tpl::Node::Kind::Padding || !shownDoc_)
            return;
        bool ok = false;
        QString current = QString::fromStdString(n->value);
        if (n->kind == tpl::Node::Kind::Unsigned || n->kind == tpl::Node::Kind::Char) current = current.section(' ', 0, 0);
        const QString text = QInputDialog::getText(this, tr("Modifier le champ"), tr("%1 (%2) :").arg(QString::fromStdString(n->name), QString::fromStdString(n->type)),
                                                   QLineEdit::Normal, current, &ok);
        if (!ok) return;
        std::vector<uint8_t> bytes;
        std::string err;
        if (n->kind == tpl::Node::Kind::BitMember) {
            QMessageBox::warning(this, tr("Modifier le champ"), tr("Les champs de bits se modifient dans l'éditeur hexa."));
            return;
        }
        if (!tpl::encodeField(*n, text.trimmed().toStdString(), bytes, &err))
            return QMessageBox::warning(this, tr("Modifier le champ"), QString::fromStdString(err)), void();
        QString werr;
        HexDocument* doc = shownDoc_;
        if (!doc->overwrite(n->offset, bytes, &werr)) return QMessageBox::warning(this, tr("Modifier le champ"), werr), void();
        // Le modèle est relu (les champs qui dépendent de la valeur changent).
        if (HexEditor* e = hub_->editorFor(doc)) {
            hub_->setActive(e);
            const QString keep = base_->text();
            if (doc->isMemory() && keep.isEmpty()) base_->setText(QString::fromStdString(cm::hexAddress(lastBase_)));
            run();
            base_->setText(keep);
        }
    }

    Workspace& ws_;
    HexHub* hub_;
    QComboBox* examples_;
    QLineEdit* base_;
    QCheckBox* auto_;
    QPlainTextEdit* code_;
    QLabel* status_;
    QTreeWidget* tree_;
    QTimer* textTimer_;
    QPointer<HexDocument> shownDoc_;
    std::shared_ptr<tpl::Result> result_;
    uint64_t lastBase_ = 0;
};

} // namespace

QWidget* createTemplatesTool(Workspace& ws) { return new TemplatesTool(ws); }
