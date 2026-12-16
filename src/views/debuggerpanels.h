// Panneaux du débogueur intégré : registres, pile, points d'arrêt, trace.
#pragma once

#include "debugger.hpp"

#include <QDialog>
#include <QWidget>

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <vector>

namespace cm {
class ModuleAnalysis;
class Process;
class SymbolTable;
}
class QComboBox;
class QLabel;
class QPlainTextEdit;
class QTableView;
class QTableWidget;

// Analyse du module qui contient une adresse (nulle s'il n'est pas analysé).
using AnalysisLookup = std::function<std::shared_ptr<const cm::ModuleAnalysis>(uint64_t)>;

// Description courte d'une valeur : fonction (symbole, ou trouvée par l'analyse), module+décalage ou chaîne pointée.
QString describeValue(const cm::Process& proc, cm::SymbolTable* symbols, const AnalysisLookup& analysis, uint64_t value);

class RegistersPanel : public QWidget {
    Q_OBJECT
public:
    RegistersPanel(cm::Process& proc, cm::SymbolTable* symbols, QWidget* parent = nullptr);
    void setSession(cm::DebugSession* session) { session_ = session; }
    void setAnalysisLookup(AnalysisLookup lookup) { analysis_ = std::move(lookup); }
    // Après un arrêt (nouvel état) ou un changement de thread.
    void refresh(bool newStop);
    // Noms seulement (analyse terminée, étiquettes changées) : les registres modifiés restent en rouge.
    void refreshNames();
    void clear();

signals:
    void showDisassembly(uint64_t address);
    void showHex(uint64_t address);
    void labBytes(uint64_t address);                        // étudier les octets désignés par ce registre
    void labChange(const QString& name, uint64_t value);    // essayer une autre valeur dans ce registre
    void threadChanged(uint32_t tid);
    void registersChanged();

private:
    void edit(int row);
    void contextMenu(const QPoint& pos);
    QString threadLabel(uint32_t tid) const;
    cm::Process& proc_;
    cm::SymbolTable* symbols_;
    AnalysisLookup analysis_;
    cm::DebugSession* session_ = nullptr;
    QComboBox* threads_;
    QTableWidget* table_;
    std::map<uint32_t, cm::CpuRegisters> previous_; // registres à l'arrêt précédent (modifications en rouge)
    std::map<uint32_t, cm::CpuRegisters> shown_;
    // Bandeau des indicateurs (ZF, CF…) : allumés en couleur, 'changed' = ceux qui ont changé.
    void showFlags(std::optional<uint64_t> value, uint64_t changed);
    std::vector<QLabel*> flags_;
    uint64_t shownStop_ = 0; // numéro du dernier arrêt montré
    int valueDigits_ = 0; // largeur choisie pour la colonne « Valeur »
};

class StackPanel : public QWidget {
    Q_OBJECT
public:
    StackPanel(cm::Process& proc, cm::SymbolTable* symbols, QWidget* parent = nullptr);
    void setAnalysisLookup(AnalysisLookup lookup) { analysis_ = std::move(lookup); }
    // is64 : taille des mots (pile 64 bits même sous WoW64) ; stop : numéro de l'arrêt, les valeurs qui ont changé
    // depuis le précédent sont en rouge.
    void showStack(uint64_t rsp, bool is64, uint64_t stop);
    void clear();

signals:
    void showDisassembly(uint64_t address);
    void showHex(uint64_t address);

private:
    cm::Process& proc_;
    cm::SymbolTable* symbols_;
    AnalysisLookup analysis_;
    QTableWidget* table_;
    std::map<uint64_t, uint64_t> previous_, shown_; // adresse → valeur, à l'arrêt précédent et à celui-ci
    uint64_t shownStop_ = 0;
    bool is64_ = true;
};

class BreakpointsPanel : public QWidget {
    Q_OBJECT
public:
    BreakpointsPanel(cm::Process& proc, cm::SymbolTable* symbols, QWidget* parent = nullptr);
    void setAnalysisLookup(AnalysisLookup lookup) { analysis_ = std::move(lookup); }
    void setSession(cm::DebugSession* session) { session_ = session; }
    void refresh();
    void editCondition(int id);
    void editAssignments(int id);
    void editLogMessage(int id);

signals:
    void showDisassembly(uint64_t address);
    void showHex(uint64_t address);
    void changed();
    void exportRequested();
    void importRequested();

private:
    cm::Process& proc_;
    cm::SymbolTable* symbols_;
    AnalysisLookup analysis_;
    cm::DebugSession* session_ = nullptr;
    QTableWidget* table_;
    std::vector<cm::Breakpoint> rows_;
    bool updating_ = false;
};

// Résultat d'une trace : instructions exécutées et registres avant chacune.
class TraceDialog : public QDialog {
    Q_OBJECT
public:
    TraceDialog(cm::Process& proc, cm::SymbolTable* symbols, std::vector<cm::TraceEntry> log, QWidget* parent = nullptr);

signals:
    void showDisassembly(uint64_t address);

private:
    cm::Process& proc_;
    std::vector<cm::TraceEntry> log_;
    std::vector<bool> slice_; // suivi de données en cours : lignes retenues (vide : aucun)
    QTableView* table_;       // modèle paresseux : le texte d'une ligne n'est calculé qu'à son affichage
    QPlainTextEdit* regs_;
};
