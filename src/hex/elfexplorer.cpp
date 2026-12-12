#include "hextools.h"
#include "disasm.hpp"
#include "symbols.hpp"
#include "workspace.h"

#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListView>
#include <QPushButton>
#include <QSortFilterProxyModel>
#include <QSplitter>
#include <QStringListModel>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <iterator>
#include <utility>

namespace {

QString number(uint64_t value) { return QStringLiteral("0x%1").arg(value, 0, 16); }

class ElfExplorer : public QWidget {
public:
    ElfExplorer(HexEditor* editor, HexHub* hub) : editor_(editor)
    {
        auto* layout = new QVBoxLayout(this);
        layout->setContentsMargins(2, 2, 2, 2);
        auto* bar = new QHBoxLayout;
        auto* filter = new QLineEdit;
        filter->setObjectName("elfFunctionFilter");
        filter->setPlaceholderText(tr("Filtrer les fonctions…"));
        filter->setAccessibleName(filter->placeholderText());
        bar->addWidget(filter, 1);
        auto* refresh = new QPushButton(tr("Actualiser"));
        refresh->setObjectName("refreshElfFunctions");
        bar->addWidget(refresh);
        locate_ = new QPushButton(tr("Instruction au curseur hexa"));
        locate_->setObjectName("locateElfByte");
        bar->addWidget(locate_);
        auto* explain = new QPushButton(tr("Expliquer l’instruction"));
        explain->setObjectName("explainElfInstruction");
        explain->setEnabled(false);
        bar->addWidget(explain);
        layout->addLayout(bar);
        auto* split = new QSplitter;
        layout->addWidget(split, 1);
        list_ = new QListView;
        list_->setObjectName("elfFunctions");
        list_->setAccessibleName(tr("Fonctions ELF"));
        list_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        split->addWidget(list_);
        model_ = new QStringListModel(this);
        proxy_ = new QSortFilterProxyModel(this);
        proxy_->setSourceModel(model_);
        proxy_->setFilterCaseSensitivity(Qt::CaseInsensitive);
        list_->setModel(proxy_);
        instructions_ = new QTreeWidget;
        instructions_->setObjectName("elfInstructions");
        instructions_->setAccessibleName(tr("Instructions de la fonction"));
        instructions_->setHeaderLabels({tr("Adresse ELF"), tr("Décalage fichier"), tr("Octets"), tr("Instruction")});
        instructions_->setRootIsDecorated(false);
        instructions_->setUniformRowHeights(true);
        for (int c = 0; c < 3; ++c) instructions_->header()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
        split->addWidget(instructions_);
        split->setStretchFactor(1, 2);
        status_ = new QLabel;
        status_->setObjectName("elfExplorerStatus");
        auto* navigation = new QHBoxLayout;
        navigation->addWidget(status_, 1);
        previous_ = new QPushButton(tr("Afficher la page précédente"));
        previous_->setObjectName("previousElfInstructions");
        navigation->addWidget(previous_);
        next_ = new QPushButton(tr("Afficher la suite"));
        next_->setObjectName("nextElfInstructions");
        navigation->addWidget(next_);
        layout->addLayout(navigation);
        connect(refresh, &QPushButton::clicked, this, &ElfExplorer::reload);
        connect(locate_, &QPushButton::clicked, this, [this, filter] {
            const auto at = editor_->cursor();
            const auto& functions = index_.functions;
            int row = -1;
            const int current = proxy_->mapToSource(list_->currentIndex()).row();
            for (size_t i = 0; i < functions.size() && functions[i].offset <= at; ++i) {
                const auto& fn = functions[i];
                if (at - fn.offset >= fn.length) continue;
                if (int(i) == current) { row = current; break; }
                if (row < 0 || fn.offset > functions[row].offset ||
                    (fn.offset == functions[row].offset && fn.knownSize && !functions[row].knownSize)) row = int(i);
            }
            seekTimer_.stop();
            if (row < 0) {
                instructions_->setCurrentItem(nullptr);
                status_->setText(tr("L’octet %1 est hors des plages de code indexées.").arg(number(at)));
                return;
            }
            const auto source = model_->index(row);
            if (!proxy_->mapFromSource(source).isValid()) filter->clear();
            list_->setCurrentIndex(proxy_->mapFromSource(source));
            seekByte(at);
        });
        seekTimer_.setInterval(0);
        connect(&seekTimer_, &QTimer::timeout, this, &ElfExplorer::seekPage);
        connect(editor_, &HexEditor::cursorChanged, this, &ElfExplorer::cancelSeek);
        connect(previous_, &QPushButton::clicked, this, &ElfExplorer::previousPage);
        connect(next_, &QPushButton::clicked, this, &ElfExplorer::more);
        connect(filter, &QLineEdit::textChanged, this, [this](const QString& text) {
            proxy_->setFilterFixedString(text);
            list_->setCurrentIndex(proxy_->index(0, 0));
            if (!index_.functions.empty() && cm::disassemblerAvailable() && !proxy_->rowCount())
                status_->setText(tr("Aucune fonction ne correspond au filtre."));
        });
        connect(list_->selectionModel(), &QItemSelectionModel::currentChanged, this, [this] {
            seekTimer_.stop();
            resetPages();
            more();
        });
        connect(instructions_, &QTreeWidget::currentItemChanged, this, &ElfExplorer::selectBytes);
        connect(instructions_, &QTreeWidget::itemClicked, this, &ElfExplorer::selectBytes);
        connect(instructions_, &QTreeWidget::currentItemChanged, this, [explain](QTreeWidgetItem* item) { explain->setEnabled(item != nullptr); });
        connect(explain, &QPushButton::clicked, this, [this, hub] {
            const auto* item = instructions_->currentItem();
            const int row = proxy_->mapToSource(list_->currentIndex()).row();
            if (!item || row < 0 || size_t(row) >= index_.functions.size()) return;
            auto* doc = editor_->document();
            const auto offset = item->data(0, Qt::UserRole).toULongLong();
            const auto bytes = doc->read(offset, item->data(1, Qt::UserRole).toUInt());
            const QByteArray raw(reinterpret_cast<const char*>(bytes.data()), qsizetype(bytes.size()));
            if (raw.toHex(' ') != item->text(2).toLatin1()) {
                reload();
                status_->setText(tr("Les octets ont changé sur le disque. Vérifiez la sélection actualisée."));
                return;
            }
            const auto& fn = index_.functions[row];
            const bool x64 = index_.architecture == cm::ElfCodeIndex::Architecture::X64;
            // Un fichier lu par blocs peut être réécrit ailleurs après cette lecture.
            const auto current = doc->file() && doc->file()->streamed() ? QJsonValue(QJsonValue::Null) : QJsonValue(item->text(2));
            QJsonObject record{{"file", doc->name()}, {"file_offset", item->text(1)}, {"bytes", item->text(2)}, {"current_bytes", current},
                               {"instruction", item->text(3)}, {"unsaved_changes", doc->dirty()},
                               {"architecture", x64 ? "x86-64" : "x86"}, {"syntax", "Intel"}, {"decoded", item->data(2, Qt::UserRole).toBool()}};
            if (record["decoded"].toBool()) {
                const auto access = cm::registerAccess(reinterpret_cast<const uint8_t*>(raw.constData()), raw.size(), item->text(0).toULongLong(nullptr, 16), x64);
                if (access.written & cm::kAccessFlags) record.insert("writes_flags", true);
                if (access.read & cm::kAccessFlags) record.insert("reads_flags", true);
                const auto nextOffset = offset + raw.size();
                const auto relativeEnd = nextOffset - fn.offset;
                if (relativeEnd < fn.length) {
                    const auto bytes = editor_->document()->read(nextOffset, std::min<uint64_t>(15, fn.length - relativeEnd));
                    const auto decoded = cm::disassemble(bytes.data(), bytes.size(), fn.address + relativeEnd, x64, 1);
                    if (!decoded.empty() && decoded.front().mnemonic != "db") {
                        const auto& next = decoded.front();
                        const QByteArray encoding(reinterpret_cast<const char*>(next.bytes.data()), qsizetype(next.bytes.size()));
                        record.insert("next_linear_instruction", QJsonObject{{"instruction", QString::fromStdString(next.text())},
                                      {"file_offset", number(nextOffset)}, {"bytes", QString::fromLatin1(encoding.toHex(' '))}});
                    }
                }
            }
            if (fn.origin == cm::ElfCodeRange::Origin::Symbol) record.insert("function", QString::fromStdString(fn.name));
            record.insert(index_.sectionRelative ? "section_offset" : "elf_address", item->text(0));
            if (index_.sectionRelative) {
                record.insert("section_index", qint64(fn.sectionIndex));
                const auto name = sectionName(fn);
                if (!name.isEmpty()) record.insert("section_name", name);
            }
            emit hub->workspace().toolRequested("assistant");
            emit hub->explainElfRequested(record, editor_->document());
        });
        connect(editor_->document(), &HexDocument::changed, this, [this] {
            if (editor_->document()->history().contentRevision() == indexedRevision_) return;
            rememberSelection();
            seekTimer_.stop();
            locate_->setEnabled(false);
            index_.functions.clear();
            model_->setStringList({});
            resetPages();
            status_->setText(tr("Le fichier a changé. Actualisez la liste des fonctions."));
        });
        reload();
    }

private:
    void hideEvent(QHideEvent* event) override
    {
        cancelSeek();
        QWidget::hideEvent(event);
    }

    void cancelSeek()
    {
        if (!seekTimer_.isActive()) return;
        seekTimer_.stop();
        showRangeStatus();
    }

    void selectBytes(QTreeWidgetItem* item)
    {
        if (!item) return;
        cancelSeek();
        const auto offset = item->data(0, Qt::UserRole).toULongLong();
        const auto end = offset + item->data(1, Qt::UserRole).toUInt();
        if (!editor_->hasSelection() || editor_->selectionBegin() != offset || editor_->selectionEnd() != end)
            editor_->selectRange(offset, end);
    }

    struct Selection {
        cm::ElfCodeRange function;
        cm::ElfCodeIndex::Architecture architecture;
        bool sectionRelative;
        std::optional<uint64_t> byteInFunction;
    };

    void rememberSelection()
    {
        const int row = proxy_->mapToSource(list_->currentIndex()).row();
        if (row < 0 || size_t(row) >= index_.functions.size()) return;
        const auto& fn = index_.functions[row];
        selection_ = Selection{fn, index_.architecture, index_.sectionRelative, {}};
        if (seekTimer_.isActive())
            selection_->byteInFunction = seekByte_ - fn.offset;
        else if (auto* item = instructions_->currentItem())
            selection_->byteInFunction = item->data(0, Qt::UserRole).toULongLong() - fn.offset;
    }

    void seekByte(uint64_t at)
    {
        seekTimer_.stop();
        int first = 0, end = instructions_->topLevelItemCount();
        while (first < end) {
            const int mid = first + (end - first) / 2;
            auto* item = instructions_->topLevelItem(mid);
            const auto start = item->data(0, Qt::UserRole).toULongLong();
            const auto len = item->data(1, Qt::UserRole).toUInt();
            if (at < start) end = mid;
            else if (at - start >= len) first = mid + 1;
            else {
                instructions_->setCurrentItem(item);
                selectBytes(item); // la ligne peut déjà être courante après un déplacement dans l'éditeur hexa
                instructions_->scrollToItem(item);
                showRangeStatus();
                return;
            }
        }
        seekByte_ = at;
        // Sur x86 l'octet visé peut se trouver au milieu d'une instruction. Repartir d'une limite décodée.
        const auto row = proxy_->mapToSource(list_->currentIndex()).row();
        const auto relative = at - index_.functions[row].offset;
        seekFrom_ = *std::prev(std::upper_bound(pageOffsets_.begin(), pageOffsets_.end(), relative));
        status_->setText(tr("Recherche de l’instruction à l’octet %1…").arg(number(at)));
        seekTimer_.start();
    }

    void seekPage()
    {
        const int row = proxy_->mapToSource(list_->currentIndex()).row();
        if (row < 0 || size_t(row) >= index_.functions.size()) {
            seekTimer_.stop();
            return;
        }
        const auto& fn = index_.functions[row];
        const auto decoded = readPage(fn, seekFrom_);
        if (decoded.empty()) {
            seekTimer_.stop();
            status_->setText(tr("Lecture des instructions impossible."));
            return;
        }
        const auto& last = decoded.back();
        const auto following = last.address - fn.address + last.bytes.size();
        if (seekByte_ - fn.offset < following) {
            seekTimer_.stop();
            if (seekFrom_ != consumed_) instructions_->clear(); // les pages intermédiaires n'ont pas été ajoutées à la vue
            displayPage(fn, decoded);
            seekByte(seekByte_);
        } else {
            seekFrom_ = following;
        }
    }

    QString sectionName(const cm::ElfCodeRange& fn) const
    {
        return fn.sectionIndex < index_.sectionNames.size() ? QString::fromStdString(index_.sectionNames[fn.sectionIndex]) : QString{};
    }

    void reload()
    {
        rememberSelection();
        seekTimer_.stop();
        const auto& src = editor_->document()->source();
        indexedRevision_ = editor_->document()->history().contentRevision();
        index_ = cm::elfCodeIndex(src.size(), [&](uint64_t at, void* dest, size_t n) { return src.readExact(at, dest, n); });
        // Une édition intermédiaire peut rendre l'en-tête illisible. Garder la position pour l'annulation.
        const auto saved = index_.functions.empty() ? std::nullopt : std::exchange(selection_, std::nullopt);
        locate_->setEnabled(!index_.functions.empty() && cm::disassemblerAvailable());
        instructions_->headerItem()->setText(0, index_.sectionRelative ? tr("Décalage dans la section") : tr("Adresse ELF"));
        QStringList labels;
        int savedRow = -1;
        for (const auto& f : index_.functions) {
            if (saved && index_.architecture == saved->architecture && index_.sectionRelative == saved->sectionRelative &&
                f.sectionIndex == saved->function.sectionIndex && f.address == saved->function.address &&
                f.origin == saved->function.origin && f.name == saved->function.name)
                savedRow = int(labels.size());
            QString label = QString::fromStdString(f.name);
            if (f.origin == cm::ElfCodeRange::Origin::Entry) label = tr("Point d’entrée ELF");
            else if (f.origin == cm::ElfCodeRange::Origin::Unwind) label = tr("Table de déroulement");
            label += "   " + number(f.address);
            if (index_.sectionRelative) {
                label += tr("   Section #%1").arg(f.sectionIndex);
                const auto name = sectionName(f);
                if (!name.isEmpty()) label += " " + name;
            }
            labels << label;
        }
        resetPages();
        model_->setStringList(labels);
        using Arch = cm::ElfCodeIndex::Architecture;
        if (index_.architecture == Arch::Invalid) status_->setText(tr("En-tête ELF invalide ou incomplet."));
        else if (index_.architecture == Arch::Unsupported) status_->setText(tr("Le désassemblage ELF prend en charge les objets et exécutables x86 et x86-64."));
        else if (!cm::disassemblerAvailable()) status_->setText(tr("Désassembleur Capstone indisponible."));
        else if (labels.isEmpty()) status_->setText(tr("Aucune fonction ni point d’entrée associé à des octets exécutables."));
        else {
            status_->setText(proxy_->rowCount() ? QString{} : tr("Aucune fonction ne correspond au filtre."));
            const auto restored = proxy_->mapFromSource(model_->index(savedRow));
            list_->setCurrentIndex(restored.isValid() ? restored : proxy_->index(0, 0));
            if (restored.isValid() && saved->byteInFunction && *saved->byteInFunction < index_.functions[savedRow].length)
                seekByte(index_.functions[savedRow].offset + *saved->byteInFunction);
        }
    }

    void more()
    {
        seekTimer_.stop();
        next_->hide();
        const int row = proxy_->mapToSource(list_->currentIndex()).row();
        if (row < 0 || size_t(row) >= index_.functions.size() || !cm::disassemblerAvailable()) return;
        const auto& fn = index_.functions[row];
        if (consumed_ >= fn.length) return;
        const auto decoded = readPage(fn, consumed_);
        if (decoded.empty()) {
            status_->setText(tr("Lecture des instructions impossible."));
            return;
        }
        displayPage(fn, decoded);
    }

    void resetPages()
    {
        instructions_->clear();
        pageOffsets_ = {0};
        consumed_ = 0;
        previous_->hide();
        next_->hide();
    }

    void previousPage()
    {
        seekTimer_.stop();
        const int row = proxy_->mapToSource(list_->currentIndex()).row();
        const auto* first = instructions_->topLevelItem(0);
        if (!first || row < 0 || size_t(row) >= index_.functions.size()) return;
        const auto& fn = index_.functions[row];
        const auto begin = first->data(0, Qt::UserRole).toULongLong() - fn.offset;
        const auto page = std::lower_bound(pageOffsets_.begin(), pageOffsets_.end(), begin);
        if (page == pageOffsets_.begin()) return;
        const auto decoded = readPage(fn, *std::prev(page));
        if (decoded.empty() || decoded.back().end() - fn.address != begin) {
            reload();
            status_->setText(tr("Les octets ont changé sur le disque. Vérifiez la sélection actualisée."));
            return;
        }
        displayPage(fn, decoded, true);
        instructions_->scrollToItem(instructions_->topLevelItem(0), QAbstractItemView::PositionAtTop);
    }

    std::vector<cm::Instruction> readPage(const cm::ElfCodeRange& fn, uint64_t start)
    {
        constexpr size_t page = 256;
        const auto bytes = editor_->document()->read(fn.offset + start, std::min<uint64_t>(fn.length - start, page * 15));
        auto decoded = cm::disassemble(bytes.data(), bytes.size(), fn.address + start, index_.architecture == cm::ElfCodeIndex::Architecture::X64, page);
        if (!decoded.empty()) {
            const auto end = decoded.back().end() - fn.address;
            const auto next = std::upper_bound(pageOffsets_.begin(), pageOffsets_.end(), start);
            if (next == pageOffsets_.end() || *next != end) {
                pageOffsets_.erase(next, pageOffsets_.end());
                pageOffsets_.push_back(end);
            }
        }
        return decoded;
    }

    void displayPage(const cm::ElfCodeRange& fn, const std::vector<cm::Instruction>& decoded, bool prepend = false)
    {
        QList<QTreeWidgetItem*> rows;
        for (const auto& ins : decoded) {
            const auto offset = fn.offset + (ins.address - fn.address);
            const QByteArray raw(reinterpret_cast<const char*>(ins.bytes.data()), qsizetype(ins.bytes.size()));
            auto* item = new QTreeWidgetItem({number(ins.address), number(offset), QString::fromLatin1(raw.toHex(' ')),
                                              QString::fromStdString(ins.text())});
            item->setData(0, Qt::UserRole, qulonglong(offset));
            item->setData(1, Qt::UserRole, uint(ins.bytes.size()));
            item->setData(2, Qt::UserRole, ins.mnemonic != "db");
            rows.append(item);
        }
        instructions_->insertTopLevelItems(prepend ? 0 : instructions_->topLevelItemCount(), rows);
        if (!prepend) consumed_ = decoded.back().end() - fn.address;
        previous_->setVisible(instructions_->topLevelItem(0)->data(0, Qt::UserRole).toULongLong() > fn.offset);
        showRangeStatus();
        next_->setVisible(consumed_ < fn.length);
    }

    void showRangeStatus()
    {
        const auto row = proxy_->mapToSource(list_->currentIndex()).row();
        if (row < 0 || size_t(row) >= index_.functions.size()) return;
        const auto& fn = index_.functions[row];
        status_->setText(fn.knownSize ? tr("Taille du symbole : %1 octets.").arg(fn.length)
                                      : tr("Taille de fonction inconnue. La vue montre les octets à partir de cette adresse."));
    }

    HexEditor* editor_;
    QTimer seekTimer_;
    uint64_t seekByte_ = 0, seekFrom_ = 0;
    cm::ElfCodeIndex index_;
    std::optional<Selection> selection_;
    std::vector<uint64_t> pageOffsets_{0}; // limites d'instructions vérifiées pour cette fonction
    uint64_t consumed_ = 0;
    uint64_t indexedRevision_ = 0;
    QListView* list_;
    QStringListModel* model_;
    QSortFilterProxyModel* proxy_;
    QTreeWidget* instructions_;
    QPushButton* previous_;
    QPushButton* next_;
    QPushButton* locate_;
    QLabel* status_;
};

} // namespace

QWidget* createElfExplorer(HexEditor* editor, HexHub* hub) { return new ElfExplorer(editor, hub); }
