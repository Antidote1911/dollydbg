// Modification d'une instruction : saisie en assembleur ou en octets, aperçu, puis écriture
// immédiate ou création d'un script (signature AOB) pour la table de triche.
#pragma once

#include <QDialog>

#include <cstdint>
#include <functional>
#include <map>
#include <vector>

namespace cm {
class Process;
}
class QLabel;
class QLineEdit;
class QPushButton;

class PatchDialog : public QDialog {
    Q_OBJECT
public:
    enum class Choice { None, Apply, Script };

    // canApply : propose « Appliquer » (écriture immédiate) en plus de « Créer un script ».
    // isPatched : indique si un octet a déjà été modifié (la signature doit porter sur le code d'origine).
    PatchDialog(cm::Process& proc, uint64_t address, bool canApply, std::function<bool(uint64_t)> isPatched = {},
                QWidget* parent = nullptr);

    bool valid() const { return valid_; } // faux si l'instruction est illisible
    Choice choice() const { return choice_; }
    uint64_t address() const { return at_; }
    const std::vector<uint8_t>& patch() const { return patch_; } // code saisi, complété par des NOP
    QString scriptDescription() const { return scriptDesc_; }
    QString script() const { return script_; }

private:
    void assembleText(const QString& text);
    void parseBytes(const QString& text);
    void refresh(const std::vector<uint8_t>& bytes);
    void showError(const QString& message);
    void fillNops();
    void createScript();
    QString codeText() const;

    cm::Process& proc_;
    uint64_t at_;
    bool is64_;
    bool valid_ = false;
    std::function<bool(uint64_t)> isPatched_;
    QString origText_;
    size_t origSize_ = 0;
    std::vector<uint8_t> code_, patch_;
    Choice choice_ = Choice::None;
    QString scriptDesc_, script_;
    QLineEdit* asmEdit_ = nullptr;
    QLineEdit* hexEdit_ = nullptr;
    QLabel* preview_ = nullptr;
    QLabel* status_ = nullptr;
    QPushButton* apply_ = nullptr;
    QPushButton* asScript_ = nullptr;
};

// Octets d'origine des zones de code modifiées à la main (clé : début de la zone).
using PatchMap = std::map<uint64_t, std::vector<uint8_t>>;

// Écrit 'bytes' en 'at' et garde les octets d'origine dans 'patches' : la zone mémorisée englobe les patchs déjà
// posés qu'elle chevauche, pour que « restaurer » rende toujours le code d'origine. Faux (et 'error') si échec.
bool writeCodePatch(cm::Process& proc, PatchMap& patches, uint64_t at, const std::vector<uint8_t>& bytes, QString* error);
// Restaure la zone modifiée qui contient 'address'. Si l'écriture échoue, conserve les octets d'origine.
bool restoreCodePatch(cm::Process& proc, PatchMap& patches, uint64_t address, QString* error = nullptr);
// Vrai si [address, address+size) chevauche une zone modifiée (size 0 : l'octet 'address').
bool overlapsCodePatch(const PatchMap& patches, uint64_t address, size_t size = 0);
