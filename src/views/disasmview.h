// Désassembleur : flèches de saut, symboles, commentaires
// calculés, patchs et scripts de la table, points d'arrêt et instruction courante du débogueur.
#pragma once

#include "disasm.hpp"
#include "types.hpp"
#include "watcher.hpp"

#include <QAbstractScrollArea>

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <vector>

namespace cm {
class DebugSession;
class ModuleAnalysis;
class Process;
class SymbolTable;
} // namespace cm
class CheatTableModel;
// Patchs manuels : adresse -> octets d'origine de la zone modifiée.
using PatchMap = std::map<uint64_t, std::vector<uint8_t>>;

class DisasmView : public QAbstractScrollArea {
    Q_OBJECT
public:
    DisasmView(cm::Process& proc, cm::SymbolTable* symbols, QWidget* parent = nullptr);
    ~DisasmView() override;
    void setAddress(uint64_t address);
    uint64_t selection() const { return sel_; }
    // Table de triche : commentaires et marque-pages y sont enregistrés.
    void setTable(CheatTableModel* table);
    // Patchs partagés (session) ; par défaut, propres à la vue.
    void setPatchMap(PatchMap* patches) { patched_ = patches ? patches : &ownPatches_; }
    // Instructions touchées par les octets étudiés dans le Labo : adresse -> numéros d'octets.
    using LabMarks = std::map<uint64_t, std::vector<int>>;
    void setVisitedCode(const std::set<uint64_t>* addresses) { visited_ = addresses; }
    void setLabMarks(const LabMarks* marks) { labMarks_ = marks; }
    // Registres vus au dernier passage sur une instruction (adresse visée affichée en commentaire).
    void setLastRegisters(uint64_t ip, const cm::CpuRegisters& regs);
    cm::SymbolTable* symbols() const { return symbols_; }
    void setDebugger(cm::DebugSession* session) { debugger_ = session; }
    // Analyse statique du module qui contient une adresse (nulle si pas encore faite) : fonctions sans
    // symbole, cas des switchs, nombre de références.
    using AnalysisProvider = std::function<std::shared_ptr<const cm::ModuleAnalysis>(uint64_t)>;
    void setAnalysisProvider(AnalysisProvider provider) { analysis_ = std::move(provider); }
    // Ligne de code source qui commence à cette adresse (« fichier:ligne  texte »), vide sinon.
    using SourceProvider = std::function<QString(uint64_t)>;
    void setSourceProvider(SourceProvider provider) { source_ = std::move(provider); }
    // Montre 'address' (instruction courante) : sélection, défilement seulement si elle est hors de vue.
    void reveal(uint64_t address);
    // Va à 'address' en retenant l'endroit quitté : retour et avance comme dans un navigateur.
    void navigateTo(uint64_t address);
    void back();
    void forward();
    // Endroits visités, du plus ancien au plus récent, et celui qui est montré (-1 : aucun).
    struct Place {
        uint64_t top = 0, address = 0;
    };
    const std::vector<Place>& places() const { return places_; }
    int place() const { return place_; }
    void showPlace(int index);
    void forgetPlaces(); // autre processus
    // Appel sur le point d'être fait, avec ses arguments (« strcmp("abc", "Labo!7") »), vide sinon.
    using CallProvider = std::function<QString(const cm::Instruction&)>;
    void setCallProvider(CallProvider provider) { call_ = std::move(provider); }
    // Aperçu (texte riche) de ce que vise la ligne : destination d'un appel ou d'un saut, mémoire lue ou écrite.
    QString targetPreview(const cm::Instruction& ins) const;
    // Nom complet de la fonction qui contient 'address' (vide si inconnue).
    QString functionName(uint64_t address) const;

signals:
    void addScript(const QString& description, const QString& script);
    void watch(uint64_t address, int size, cm::WatchKind kind);
    void followInHex(uint64_t address);
    void selectionChanged(uint64_t address);
    void placesChanged();
    void findReferences(uint64_t address);
    void searchInstructions(uint64_t address, const QString& text);
    void accessList(const cm::Instruction& ins);
    void toggleBreakpoint(uint64_t address);
    void conditionalBreakpoint(uint64_t address);
    void hardwareBreakpoint(uint64_t address);
    void changeRegisters(uint64_t address);
    void logBreakpoint(uint64_t address, const QString& suggestion); // point d'arrêt journal, texte proposé
    void runToCursor(uint64_t address);
    void setInstructionPointer(uint64_t address);
    void patchesChanged();
    void restoreRequested(uint64_t address); // « Restaurer le code d'origine » (le patch reste, désactivé)
    void labelRequested(uint64_t address);
    // Analyse : instructions qui accèdent au même champ [reg + disp] ; recherche dans la fonction.
    void fieldAccesses(uint64_t address, int64_t disp, uint8_t size);
    void searchInFunction(uint64_t address, const QString& text);
    void analyzeRequested(uint64_t address);
    void clearLabMarksRequested();
    void clearVisitedCodeRequested();
    void labRequested(uint64_t address);
    void labStopRequested(uint64_t address); // les essais du Labo s'arrêtent ici
    void hiddenTextsRequested(uint64_t address);   // étudier la fonction qui contient cette adresse
    void decompileRequested();
    void watchExpression(const QString& expression, int type); // mémoire lue ou écrite par une instruction (cm::ValueType, -1 = automatique)
    void callTreeRequested(uint64_t address);
    void graphRequested(uint64_t address); // graphe de la fonction qui contient cette adresse

protected:
    void paintEvent(QPaintEvent*) override;
    bool viewportEvent(QEvent* event) override; // infobulle : aperçu de la destination, lignes coupées
    void keyPressEvent(QKeyEvent*) override;
    void mousePressEvent(QMouseEvent*) override;
    void mouseDoubleClickEvent(QMouseEvent*) override;
    void wheelEvent(QWheelEvent*) override;
    void contextMenuEvent(QContextMenuEvent*) override;

private:
    int visibleRows() const;
    void scrollLines(int n);
    void select(uint64_t address);
    void follow(uint64_t target);
    std::optional<uint64_t> branchTarget(const cm::Instruction& i) const;
    void nopSelected();
    void editSelected();
    void restoreSelected();
    void makeSignature();
    void makeInjection(const QString& captureRegister = {});
    // cm::JumpPatch, sur le saut 'from' (la sélection par défaut) ; redirection vers 'to' sans la demander.
    void patchJump(int kind, bool asScript, std::optional<uint64_t> from = {}, std::optional<uint64_t> to = {});
    void nopScript();
    void editComment();
    void addBookmark();
    void searchDialog();
    // Écrit 'bytes' à 'at' en mémorisant les octets d'origine (pour « Restaurer le code d'origine »).
    bool writePatch(uint64_t at, const std::vector<uint8_t>& bytes);
    bool isPatched(uint64_t address) const;
    // Instruction [address, address+size) modifiée à la main dans cette vue.
    bool overlapsManualPatch(uint64_t address, size_t size) const;
    // Script actif de la table qui modifie [address, address+size) : sa ligne, -1 sinon.
    int scriptPatchAt(uint64_t address, size_t size) const;
    QString addressLabel(uint64_t address, bool* functionStart) const;
    QString addressLabelText(uint64_t address) const
    {
        bool start = false;
        return addressLabel(address, &start);
    }
    // Opérandes affichés : « tally+30 » au lieu de l'adresse brute d'un saut ou d'un appel direct.
    QString operandText(const cm::Instruction& ins, bool* named = nullptr) const;
    // Début des opérandes : repoussé pour un mnémonique long (vpcmpeqb), qui les toucherait sinon.
    int operandX(const cm::Instruction& ins) const;
    // Largeurs des colonnes selon la place : les octets et l'adresse cèdent avant le commentaire.
    void layoutColumns();
    QString autoComment(const cm::Instruction& ins) const;
    QString targetName(uint64_t target) const;
    QString addressExpression(uint64_t address) const;
    std::map<uint64_t, QString> resolveNotes(bool bookmarks) const;
    void drawArrows(QPainter& p, int left, int right);
    cm::Process& proc_;
    cm::SymbolTable* symbols_;
    cm::DebugSession* debugger_ = nullptr;
    AnalysisProvider analysis_;
    SourceProvider source_;
    CallProvider call_;
    std::shared_ptr<const cm::ModuleAnalysis> analysisAt(uint64_t address) const;
    CheatTableModel* table_ = nullptr;
    uint64_t top_ = 0, sel_ = 0;
    std::vector<cm::Instruction> lines_;
    std::vector<QString> clipped_; // texte entier des lignes coupées par le bord droit (vide sinon)
    std::vector<Place> places_;
    int place_ = -1;
    void keepPlace(); // retient l'endroit montré avant de le quitter
    PatchMap ownPatches_;
    PatchMap* patched_ = &ownPatches_; // octets d'origine des zones modifiées à la main
    const std::set<uint64_t>* visited_ = nullptr;
    const LabMarks* labMarks_ = nullptr;
    std::map<uint64_t, cm::CpuRegisters> lastRegs_;
    std::optional<uint64_t> redirectFrom_; // saut dont on choisit la destination par clic droit
    std::optional<std::pair<uint64_t, bool>> ipBranch_; // saut conditionnel courant : adresse, pris
    int highlightReg_ = -1; // famille de registre surlignée (clic sur un registre)
    int charW_ = 8, lineH_ = 16;
    int arrowsW_ = 0, addrX_ = 0, bytesX_ = 0, mnemX_ = 0, opX_ = 0, commentX_ = 0;
    int shownBytes_ = 6; // octets affichés par instruction (0 : colonne masquée)
};
