// Outils d'analyse statique : fonctions et chaînes d'un module analysé, et liste de résultats
// (références croisées, accès à un champ, recherche d'instructions).
#pragma once

#include "workspace.h"

#include <QHash>
#include <QWidget>

class QComboBox;
class QHBoxLayout;
class QLabel;
class QLineEdit;
class QTreeWidget;
class QTreeWidgetItem;
class QToolButton;

// Nom « fonction+décalage » d'une adresse : symbole, étiquette ou fonction trouvée par l'analyse.
QString codeLocation(Workspace& ws, uint64_t address);

class AnalysisRowsModel;
class AnalysisRowsProxy;
class QProgressBar;
class QTreeView;

// Base commune : module analysé choisi, filtre, liste triable. Modèle de données (pas un objet par ligne) :
// des dizaines de milliers de fonctions ou de chaînes (programme Delphi) se listent et se trient sans
// figer l'interface ; le texte d'une adresse n'est calculé qu'à l'affichage de sa ligne.
class AnalysisListTool : public QWidget {
    Q_OBJECT
public:
    explicit AnalysisListTool(Workspace& ws, QWidget* parent = nullptr);

protected:
    virtual void fill(const cm::ModuleAnalysis& a) = 0;
    void rebuild();
    std::shared_ptr<const cm::ModuleAnalysis> current() const;
    void applyFilter();
    uint64_t addressAt(const QModelIndex& index) const;
    Workspace& ws_;
    QHBoxLayout* bar_ = nullptr;
    QComboBox* module_;
    QLineEdit* filter_;
    QLabel* count_;
    QProgressBar* busy_;
    QTreeView* list_ = nullptr;
    AnalysisRowsModel* model_ = nullptr;
    AnalysisRowsProxy* proxy_ = nullptr;
    void setupList(const QStringList& headers, int sortColumn);
    // Largeur maximale (en caractères) d'une colonne ajustée à son contenu ; au-delà, défilement horizontal.
    QHash<int, int> maxChars_;

private:
    void refreshModules(bool rebuildList);
    void showBusy();
};

QWidget* createCallTreeTool(Workspace& ws);
QWidget* createProgramStudyTool(Workspace& ws);

class FunctionsTool : public AnalysisListTool {
public:
    explicit FunctionsTool(Workspace& ws, QWidget* parent = nullptr);

protected:
    void fill(const cm::ModuleAnalysis& a) override;

private:
    void showLibrary(); // ou non, selon le bouton
    QToolButton* library_; // visible quand le module contient des fonctions de bibliothèque reconnues
};

class StringsTool : public AnalysisListTool {
public:
    explicit StringsTool(Workspace& ws, QWidget* parent = nullptr);

protected:
    void fill(const cm::ModuleAnalysis& a) override;
};

class ResultsTool : public QWidget {
public:
    explicit ResultsTool(Workspace& ws, QWidget* parent = nullptr);

private:
    void show(const QString& title, const QList<Workspace::ResultRow>& rows);
    void applyFilter();
    Workspace& ws_;
    QLabel* title_;
    QLineEdit* filter_;
    QTreeWidget* list_;
};

// Requêtes communes aux vues : elles remplissent l'outil Résultats (analyse prête) ou renvoient faux.
namespace analysisqueries {
bool references(Workspace& ws, uint64_t target);
bool fieldAccesses(Workspace& ws, uint64_t near, int64_t disp, uint8_t size);
// Instructions d'une fonction (celle qui contient 'near') dont le texte contient 'text'.
bool searchInFunction(Workspace& ws, uint64_t near, const QString& text);
} // namespace analysisqueries
