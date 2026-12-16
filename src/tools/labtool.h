// Page Labo : quatre questions posées au programme arrêté, auxquelles des milliers de doubles jetables répondent
// (lab.hpp). Le programme lui-même n'avance pas.
#pragma once

#include "lab.hpp"
#include "labquery.h"

#include <QElapsedTimer>
#include <QFutureWatcher>
#include <QString>
#include <QTimer>
#include <QWidget>

#include <atomic>
#include <functional>
#include <optional>
#include <vector>

class QButtonGroup;
class QCheckBox;
class QComboBox;
class QFormLayout;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QSpinBox;
class QStackedWidget;
class QTableWidget;
class Workspace;

class LabTool : public QWidget {
    Q_OBJECT
public:
    enum Question { Formula, Influence, Climb, Find };
    explicit LabTool(Workspace& ws, QWidget* parent = nullptr);
    ~LabTool() override;

    void setFunction(uint64_t address);
    void ask(Question question);
    void start();
    void stop(); // attend la fin de l'expérience en cours
    bool running() const { return running_; }

protected:
    void showEvent(QShowEvent* event) override;

private:
    // Travail mené hors du fil de l'interface ; il renvoie de quoi afficher la réponse.
    using Answer = std::function<void()>;
    using Job = std::function<Answer(cm::Lab&, const cm::LabProgress&)>;
    using Target = labquery::Target;
    std::optional<Target> target(); // fonction saisie ; sinon affiche pourquoi
    std::optional<cm::LabValue> value(const QComboBox* kind, const QLineEdit* field);
    Job formulaJob();
    Job influenceJob();
    Job climbJob();
    Job findJob();
    void launch(Job job);
    void finished();
    void refreshState();
    void proposeFunction(); // champ vide ou jamais touché : la fonction montrée par le CPU
    void refreshStackOnly();
    void refreshModules();
    void clearAnswer();
    void answer(const QString& verdict, const QString& detail, bool good);
    void setColumns(const QStringList& headers);
    void addRow(const QStringList& cells, const std::vector<uint64_t>& addresses, const QColor& color = {});
    QString place(uint64_t address) const;
    QString describe(const cm::LabOutcome& outcome) const;

    Workspace& ws_;
    QButtonGroup* questions_;
    QLabel* intro_;
    QLabel* state_;
    QWidget* functionRow_;
    QLineEdit* function_;
    QString proposed_; // dernière fonction remplie d'office
    QStackedWidget* forms_;
    QCheckBox* stackOnly_; // programme 32 bits
    // Que calcule… ?
    QSpinBox* arguments_;
    // Où agit… ?
    QComboBox* influenceFrom_;
    QStackedWidget* influenceInput_;
    QComboBox* influenceKind_;
    QLineEdit* influenceValue_;
    QComboBox* influenceOrder_;
    QLineEdit* influenceAddress_;
    QSpinBox* influenceSize_;
    // Quelle entrée… ?
    QSpinBox* climbLength_;
    QComboBox* climbAlphabet_;
    // Quelle fonction… ?
    QComboBox* findModule_;
    struct ExampleRow {
        QComboBox* inKind;
        QLineEdit* in;
        QComboBox* outKind;
        QLineEdit* out;
    };
    std::vector<ExampleRow> examples_;
    QLineEdit* findExtra_;

    QPushButton* run_;
    QProgressBar* progress_;
    QLabel* verdict_;
    QLabel* detail_;
    QTableWidget* table_;

    bool running_ = false;
    std::atomic<bool> cancel_{false};
    std::atomic<int> permille_{0};
    std::atomic<size_t> runs_{0};
    QElapsedTimer clock_;
    QTimer poll_;
    struct Result {
        Answer show;
        QString error;
    };
    QFutureWatcher<Result> watcher_;
};

QWidget* createLabTool(Workspace& ws);
