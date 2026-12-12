// Repris de CheatMagic (licence MIT).
#include "patchdialog.h"

#include "assembler.hpp"
#include "disasm.hpp"
#include "expression.hpp"
#include "process.hpp"
#include "style.h"
#include "types.hpp"

#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QVBoxLayout>

#include <algorithm>

using namespace cm;

namespace {
QString hexText(const std::vector<uint8_t>& b) { return QString::fromStdString(toHex(b.data(), b.size())); }

QString joinText(const std::vector<Instruction>& v)
{
    QStringList parts;
    for (auto& i : v) parts << QString::fromStdString(i.text());
    return parts.join(QStringLiteral("; "));
}

size_t decodedSize(const std::vector<Instruction>& v)
{
    size_t n = 0;
    for (auto& i : v) n += i.bytes.size();
    return n;
}
} // namespace

PatchDialog::PatchDialog(Process& proc, uint64_t address, bool canApply, std::function<bool(uint64_t)> isPatched,
                         QWidget* parent)
    : QDialog(parent), proc_(proc), at_(address), is64_(proc.codeIs64(address)), isPatched_(std::move(isPatched))
{
    setWindowTitle(tr("Modifier l'instruction"));
    resize(640, 0);
    auto cur = proc_.isOpen() && disassemblerAvailable() ? disassembleOne(proc_, at_) : std::nullopt;
    if (!cur) return;
    valid_ = true;
    origText_ = QString::fromStdString(cur->text());
    origSize_ = cur->bytes.size();

    auto* lay = new QVBoxLayout(this);
    auto* where = new QLabel(tr("Adresse : %1\nActuelle : %2   %3")
                                 .arg(QString::fromStdString(proc_.describeAddress(at_)), hexText(cur->bytes), origText_));
    where->setFont(monospaceFont());
    where->setTextInteractionFlags(Qt::TextSelectableByMouse);
    lay->addWidget(where);
    auto* form = new QFormLayout;
    asmEdit_ = new QLineEdit(origText_);
    asmEdit_->setFont(monospaceFont());
    asmEdit_->setPlaceholderText(tr("ex. : sub eax, 0 — nombres en hexadécimal (#10 = décimal), instructions séparées par ;"));
    hexEdit_ = new QLineEdit(hexText(cur->bytes));
    hexEdit_->setFont(monospaceFont());
    form->addRow(tr("Instruction :"), asmEdit_);
    form->addRow(tr("Octets :"), hexEdit_);
    lay->addLayout(form);
    preview_ = new QLabel;
    preview_->setFont(monospaceFont());
    preview_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    lay->addWidget(preview_);
    status_ = new QLabel;
    status_->setWordWrap(true);
    lay->addWidget(status_);

    auto* box = new QDialogButtonBox;
    auto* nop = box->addButton(tr("NOP"), QDialogButtonBox::ResetRole);
    nop->setToolTip(tr("Remplace l'instruction par des NOP (elle ne fait plus rien)."));
    asScript_ = box->addButton(tr("Créer un script"), QDialogButtonBox::ActionRole);
    asScript_->setToolTip(tr("Ajoute à la table un script (avec signature AOB) qui applique ce patch quand on le coche."));
    if (canApply) {
        apply_ = box->addButton(tr("Appliquer"), QDialogButtonBox::AcceptRole);
        apply_->setToolTip(tr("Écrit le nouveau code dans le processus (annulable avec « Restaurer le code d'origine »)."));
    }
    box->addButton(QDialogButtonBox::Cancel);
    (apply_ ? apply_ : asScript_)->setDefault(true);
    lay->addWidget(box);

    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(asmEdit_, &QLineEdit::textEdited, this, &PatchDialog::assembleText);
    connect(hexEdit_, &QLineEdit::textEdited, this, &PatchDialog::parseBytes);
    connect(nop, &QPushButton::clicked, this, &PatchDialog::fillNops);
    connect(asScript_, &QPushButton::clicked, this, &PatchDialog::createScript);
    if (apply_)
        connect(apply_, &QPushButton::clicked, this, [this] {
            if (patch_.empty()) return;
            choice_ = Choice::Apply;
            accept();
        });

    refresh(cur->bytes);
    asmEdit_->setFocus();
    asmEdit_->selectAll();
}

QString PatchDialog::codeText() const { return joinText(disassemble(code_.data(), code_.size(), at_, is64_, 64)); }

void PatchDialog::showError(const QString& message)
{
    code_.clear();
    patch_.clear();
    preview_->clear();
    status_->setStyleSheet(QStringLiteral("color: %1").arg(Colors::Changed.name()));
    status_->setText(message);
    if (apply_) apply_->setEnabled(false);
    asScript_->setEnabled(false);
}

void PatchDialog::refresh(const std::vector<uint8_t>& bytes)
{
    // Le patch recouvre des instructions entières : on complète par des NOP jusqu'à la fin de la
    // dernière instruction touchée, pour ne pas laisser de morceau d'instruction derrière.
    auto orig = disassemble(proc_, at_, 64);
    size_t len = 0, covered = 0;
    for (auto& i : orig) {
        if (len >= bytes.size()) break;
        len += i.bytes.size();
        ++covered;
    }
    if (len < bytes.size()) return showError(tr("Code trop long pour la zone désassemblable à cette adresse."));
    std::vector<uint8_t> padded = bytes;
    padded.resize(len, 0x90);
    auto ins = disassemble(padded.data(), padded.size(), at_, is64_, 128);
    if (decodedSize(ins) != padded.size()) return showError(tr("Ces octets ne forment pas des instructions valides."));
    code_ = bytes;
    patch_ = std::move(padded);
    QStringList rows;
    for (auto& i : ins)
        rows << QStringLiteral("%1  %2  %3")
                    .arg(QString::fromStdString(proc_.describeAddress(i.address)), hexText(i.bytes).leftJustified(20),
                         QString::fromStdString(i.text()));
    preview_->setText(rows.join('\n'));
    QString msg;
    const size_t pad = len - bytes.size();
    if (covered > 1)
        msg = tr("Plus long que l'instruction d'origine : écrase aussi %n instruction(s) suivante(s).", nullptr,
                 static_cast<int>(covered - 1));
    else if (pad == 0) msg = tr("Même taille que l'instruction d'origine.");
    if (pad) msg += (msg.isEmpty() ? QString() : QStringLiteral(" ")) + tr("Complété par %n NOP.", nullptr, static_cast<int>(pad));
    status_->setStyleSheet(covered > 1 ? QStringLiteral("color: %1").arg(Colors::Changed.name()) : QString());
    status_->setText(msg);
    if (apply_) apply_->setEnabled(true);
    asScript_->setEnabled(true);
}

void PatchDialog::assembleText(const QString& text)
{
    std::string err;
    // Les opérandes peuvent nommer des symboles ou des adresses : jmp "jeu"+1234, mov eax, [monSymbole].
    AsmResolver resolve = [this](std::string_view t) { return evaluateAddress(&proc_, t); };
    auto b = assemble(text.toStdString(), at_, is64_, &err, resolve);
    if (!b) return showError(QString::fromStdString(err));
    hexEdit_->setText(hexText(*b));
    refresh(*b);
}

void PatchDialog::parseBytes(const QString& text)
{
    auto b = parseHexBytes(text.toStdString());
    if (!b) return showError(tr("Octets hexadécimaux invalides."));
    auto ins = disassemble(b->data(), b->size(), at_, is64_, 64);
    if (decodedSize(ins) == b->size()) asmEdit_->setText(joinText(ins));
    refresh(*b);
}

void PatchDialog::fillNops()
{
    std::vector<uint8_t> nops(origSize_, 0x90);
    hexEdit_->setText(hexText(nops));
    asmEdit_->setText(QStringLiteral("nop"));
    refresh(nops);
}

void PatchDialog::createScript()
{
    if (patch_.empty()) return;
    // La signature et la section [DISABLE] doivent porter sur le code d'origine.
    if (isPatched_)
        for (uint64_t a = at_; a < at_ + patch_.size(); ++a)
            if (isPatched_(a)) {
                QMessageBox::information(this, tr("Script"),
                                         tr("Cette zone est déjà modifiée : restaurez d'abord le code d'origine "
                                            "(clic droit > Restaurer le code d'origine) pour créer le script."));
                return;
            }
    std::vector<uint8_t> orig(patch_.size());
    std::string mod, err;
    auto sig = makeSignature(proc_, at_, &mod, &err);
    if (!sig || !proc_.readExact(at_, orig.data(), orig.size())) {
        QMessageBox::warning(this, tr("Script"), QString::fromStdString(err.empty() ? proc_.lastError() : err));
        return;
    }
    const bool allNop = std::all_of(patch_.begin(), patch_.end(), [](uint8_t b) { return b == 0x90; });
    const QString newText = allNop ? QStringLiteral("nop") : codeText();
    const QString name = QStringLiteral("cm_%1").arg(at_ & 0xFFFFFF, 6, 16, QLatin1Char('0'));
    const QString enable = allNop ? QStringLiteral("nop ") + QString::number(patch_.size(), 16) : QStringLiteral("db ") + hexText(patch_);
    script_ = QStringLiteral("[ENABLE]\n"
                             "// %1  ->  %2\n"
                             "aobscanmodule(%3, %4, %5)\n"
                             "registersymbol(%3)\n"
                             "%3:\n"
                             "  %6\n"
                             "\n"
                             "[DISABLE]\n"
                             "%3:\n"
                             "  db %7\n"
                             "unregistersymbol(%3)\n")
                  .arg(origText_, newText, name, QString::fromStdString(mod), QString::fromStdString(*sig), enable,
                       hexText(orig));
    scriptDesc_ = allNop ? tr("NOP : %1").arg(origText_) : tr("Patch : %1").arg(newText);
    choice_ = Choice::Script;
    accept();
}

bool writeCodePatch(cm::Process& proc, PatchMap& patches, uint64_t at, const std::vector<uint8_t>& bytes, QString* error)
{
    uint64_t start = at, end = at + bytes.size();
    for (bool grew = true; grew;) {
        grew = false;
        for (auto& [a, orig] : patches) {
            const uint64_t e = a + orig.size();
            if (a < end && e > start && (a < start || e > end)) {
                start = std::min(start, a);
                end = std::max(end, e);
                grew = true;
            }
        }
    }
    std::vector<uint8_t> orig(static_cast<size_t>(end - start));
    if (!proc.readExact(start, orig.data(), orig.size()) || !proc.write(at, bytes)) {
        if (error) *error = QString::fromStdString(proc.lastError());
        return false;
    }
    for (auto it = patches.begin(); it != patches.end();) {
        if (it->first >= start && it->first + it->second.size() <= end) {
            std::copy(it->second.begin(), it->second.end(), orig.begin() + static_cast<ptrdiff_t>(it->first - start));
            it = patches.erase(it);
        } else ++it;
    }
    patches[start] = std::move(orig);
    return true;
}

bool restoreCodePatch(cm::Process& proc, PatchMap& patches, uint64_t address, QString* error)
{
    if (error) error->clear();
    for (auto it = patches.begin(); it != patches.end(); ++it)
        if (address >= it->first && address - it->first < it->second.size()) {
            if (!proc.write(it->first, it->second)) {
                if (error) {
                    *error = QObject::tr("Impossible de restaurer les octets à 0x%1.").arg(it->first, 0, 16);
                    const QString detail = proc.isOpen() ? QString::fromStdString(proc.lastError()) : QObject::tr("Aucun processus ouvert.");
                    if (!detail.isEmpty()) *error += QLatin1Char('\n') + detail;
                }
                return false;
            }
            std::vector<uint8_t> verified(it->second.size());
            if (!proc.readExact(it->first, verified.data(), verified.size()) || verified != it->second) {
                if (error) *error = QObject::tr("Impossible de vérifier les octets restaurés à 0x%1.").arg(it->first, 0, 16);
                return false;
            }
            patches.erase(it);
            return true;
        }
    return false;
}

bool overlapsCodePatch(const PatchMap& patches, uint64_t address, size_t size)
{
    const uint64_t end = address + std::max<size_t>(size, 1);
    auto it = patches.lower_bound(end);
    if (it == patches.begin()) return false;
    --it;
    return it->first + it->second.size() > address;
}
