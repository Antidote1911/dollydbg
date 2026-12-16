// Outils de triche : recherche de valeurs, table de
// triche, speedhack. Chacun est un panneau comme les autres.
#pragma once

#include "luaengine.h"
#include "scanner.hpp"

#include <QFutureWatcher>
#include <QTimer>
#include <QWidget>

#include <memory>

class QCheckBox;
class QComboBox;
class QDoubleSpinBox;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QSpinBox;
class QTableView;
class ScanResultsModel;
class Workspace;

class EmptyHint;

class ScannerTool : public QWidget {
public:
    explicit ScannerTool(Workspace& ws, QWidget* parent = nullptr);
    ~ScannerTool() override;

protected:
    bool eventFilter(QObject* watched, QEvent* event) override; // largeur des résultats

private:
    struct ScanOutcome {
        bool ok = false;
        QString error;
    };
    QWidget* buildScanPanel();
    void processChanged();
    void stopScan();
    void updateScanTypes();
    void updateScanUi();
    void startScan(bool first);
    void scanFinished();
    void undoScan();
    void showResults();
    // Fin d'un scan (panneau ou script) : journal, liste et boutons.
    void finishScan(bool ok, const QString& error, bool script = false);
    // scan.first / scan.next de Lua : les champs du panneau reçoivent la demande, puis le scan s'exécute sans rendre
    // la main (le script lit le résultat juste après).
    bool scriptScan(const LuaEngine::UiHooks::ScanRequest& request, QString* error);
    cm::Sign scanSign() const;
    cm::ScanParams collectParams() const;
    QList<int> selectedRows() const;
    void addResultsToTable(const QList<int>& rows);
    void contextMenu(const QPoint& pos);

    Workspace& ws_;
    std::unique_ptr<cm::Scanner> scanner_;
    ScanResultsModel* results_;
    QTableView* resultsView_ = nullptr;
    EmptyHint* hint_ = nullptr;
    QLabel* foundLabel_ = nullptr;
    QProgressBar* progress_ = nullptr;
    QLineEdit *value1_ = nullptr, *value2_ = nullptr, *start_ = nullptr, *end_ = nullptr;
    QLabel *andLabel_ = nullptr, *roundingLabel_ = nullptr;
    QCheckBox *hex_ = nullptr, *invert_ = nullptr, *signed_ = nullptr, *caseSensitive_ = nullptr, *writable_ = nullptr,
              *executable_ = nullptr, *fastScan_ = nullptr, *pauseScan_ = nullptr;
    QComboBox *scanType_ = nullptr, *valueType_ = nullptr, *rounding_ = nullptr, *module_ = nullptr;
    QPushButton *firstBtn_ = nullptr, *nextBtn_ = nullptr, *undoBtn_ = nullptr, *cancelBtn_ = nullptr;
    QSpinBox* alignment_ = nullptr;
    QTimer refreshTimer_, progressTimer_;
    QFutureWatcher<ScanOutcome> scanWatcher_;
    bool scanning_ = false;
    bool resumeAfterScan_ = false; // jeu arrêté par le débogueur le temps du scan
};

class CheatTableTool : public QWidget {
public:
    explicit CheatTableTool(Workspace& ws, QWidget* parent = nullptr);
    // Boîte « Ajouter une adresse » (aussi dans le menu Triche).
    static void addAddressDialog(Workspace& ws, QWidget* parent);
    static void newScriptDialog(Workspace& ws, QWidget* parent);

private:
    QList<int> selectedRows() const;
    void contextMenu(const QPoint& pos);
    void editScript(int row);
    void changeValue(const QList<int>& rows);
    void removeRows(const QList<int>& rows);
    void newGroup(const QList<int>& rows);
    void applyCollapsedRows();

    Workspace& ws_;
    QTableView* view_;
};

QWidget* createSpeedhackTool(Workspace& ws);
