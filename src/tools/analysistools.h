// Outils d'analyse statique : fonctions et chaînes d'un module analysé, et liste de résultats
// (références croisées, accès à un champ, recherche d'instructions).
#pragma once

#include "workspace.h"

#include <QWidget>

class QComboBox;
class QLabel;
class QLineEdit;
class QTreeWidget;
class QTreeWidgetItem;

// Nom « fonction+décalage » d'une adresse : symbole, étiquette ou fonction trouvée par l'analyse.
QString codeLocation(Workspace& ws, uint64_t address);

// Base commune : module analysé choisi, filtre, liste triable.
class AnalysisListTool : public QWidget {
    Q_OBJECT
public:
    explicit AnalysisListTool(Workspace& ws, QWidget* parent = nullptr);

protected:
    virtual void fill(const cm::ModuleAnalysis& a) = 0;
    void rebuild();
    std::shared_ptr<const cm::ModuleAnalysis> current() const;
    void applyFilter();
    Workspace& ws_;
    QComboBox* module_;
    QLineEdit* filter_;
    QLabel* count_;
    QTreeWidget* list_;

private:
    void refreshModules();
};

class FunctionsTool : public AnalysisListTool {
public:
    explicit FunctionsTool(Workspace& ws, QWidget* parent = nullptr);

protected:
    void fill(const cm::ModuleAnalysis& a) override;
};

class StringsTool : public AnalysisListTool {
public:
    explicit StringsTool(Workspace& ws, QWidget* parent = nullptr);

protected:
    void fill(const cm::ModuleAnalysis& a) override;
};

// Résultats de la dernière recherche (références, champ, instructions).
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
