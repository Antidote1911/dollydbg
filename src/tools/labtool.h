// Page Labo : questions posées au programme arrêté, auxquelles des milliers de doubles jetables répondent
// (lab.hpp). Le programme lui-même n'avance pas.
#pragma once

#include "debugger.hpp"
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
    enum Question { Formula, Influence, Climb, Find, WhatIf, Compare, Crack, Call };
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
    std::optional<uint64_t> functionAddress(); // adresse saisie ; sinon affiche pourquoi
    std::optional<Target> target(); // fonction contenant cette adresse
    std::optional<cm::LabValue> value(const QComboBox* kind, const QLineEdit* field);
    Job formulaJob();
    Job influenceJob();
    Job climbJob();
    Job findJob();
    Job whatIfJob();
    Job compareJob();
    QWidget* callForm();
    void suggestCall();
    void resetCalls();
    void clearCallResult();
    void refreshCallControls();
    static constexpr int kCallSeconds = 3;
    static QString bytesText(const std::vector<uint8_t>& bytes);
    static QString returnedText(const std::vector<uint8_t>& memory);
    enum ReturnKind { AutoReturn, IntReturn, VoidReturn };
    struct CallSpec {
        uint64_t function;
        cm::LabAbi abi;
        std::vector<labquery::CallArgument> args;
        size_t outputSize = 0;
        QString lua, display;
        QStringList values;
        std::vector<bool> text;
        bool stackOnly = false;
    };
    std::optional<CallSpec> readCall();
    Job callJob();
    Job compareCallsJob(CallSpec a, CallSpec b);
    void showCallComparison(const CallSpec& a, const CallSpec& b, int kind, const cm::LabCallComparison& comparison,
                            const std::vector<cm::LabDifference>& differences);
    void showMemoryChanges(const std::vector<cm::LabDifference>& differences, bool& cut);
    void showComparisons(const cm::LabComparisons& found, uint64_t chosen, const QString& note = {});
    void launch(Job job);
    void launchCrack(); // « Quel est le mot de passe ? » : le solveur, sans les doubles (crack.h)
    void finished();
    QString idleLabel() const; // texte du bouton au repos
    void refreshState();
    void showIdleState();
    void proposeFunction(); // champ vide ou jamais touché : la fonction montrée par le CPU
    void refreshStackOnly();
    void refreshRows(); // lignes communes : fonction, arrêt, pile
    bool fromStop() const; // la question part de l'arrêt actuel
    void studyBytes(uint64_t address, int size);
    void proposeChange(const QString& place, int size, uint64_t value);
    // Où s'arrêter : adresse choisie, sinon retour de la fonction en cours. Faux : raison affichée.
    struct Stop {
        uint64_t until = 0, orUntil = 0;
        bool chosen = false;
    };
    std::optional<Stop> stopAddress();
    // Formulaire commun à « Où agit chaque octet ? » et « À quoi l'entrée est-elle comparée ? ».
    struct Entry {
        bool here = false; // depuis l'arrêt ; sinon la fonction est appelée avec 'input'
        std::vector<uint8_t> input;
        uint64_t address = 0;
        size_t size = 0;
        int order = 0; // des arguments
        Target target;
        Stop stop;
        // Écrit l'entrée et prépare l'essai ; les octets étudiés sont [setup.address, + setup.input.size()).
        void prepare(const cm::Lab& lab, cm::LabCompareSetup& setup) const;
        cm::CpuRegisters registers{}; // à l'arrêt
    };
    std::optional<Entry> entry();
    // Compare réutilise le formulaire d'Influence, les suivants sont décalés d'une place.
    static int formOf(Question question) { return question == Compare ? Influence : question - (question > Compare); }
    void refreshModules();
    void clearAnswer();
    void clearTable();
    void answer(const QString& verdict, const QString& detail, bool good);
    void setColumns(const QStringList& headers);
    void addRow(const QStringList& cells, const std::vector<uint64_t>& addresses, const QColor& color = {});
    void addMemoryRow(const QString& what, uint64_t address, const QString& without, const QString& with, const QColor& color = {});
    QString place(uint64_t address) const;
    QString memoryPlace(uint64_t address) const; // relatif à rsp s'il est dans la pile
    QString describe(const cm::LabOutcome& outcome, uint64_t until = 0) const; // until : arrêt choisi, qui n'est pas un retour

    Workspace& ws_;
    QButtonGroup* questions_;
    QLabel* intro_;
    QLabel* state_;
    QWidget* functionRow_;
    QLineEdit* function_;
    QString proposed_; // dernière fonction remplie d'office
    QWidget* stopRow_;
    QLineEdit* stop_;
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
    // Et si… ?
    struct ChangeRow {
        QComboBox* place;
        QComboBox* kind;
        QLineEdit* value;
    };
    std::vector<ChangeRow> changes_;
    // Quel est le mot de passe ?
    QSpinBox* crackTime_;
    QSpinBox* crackSize_;
    // Que donne cet appel ?
    struct CallRow {
        QComboBox* kind;
        QLineEdit* value;
        QSpinBox* size;
        QLabel* label;
    };
    std::vector<CallRow> callRows_;
    QComboBox* callCount_;
    QComboBox* callReturn_;
    QPushButton* copyLua_;
    QPushButton* keepCall_;
    QPushButton* callGraph_;
    QLabel* prototype_;
    uint64_t suggestedAddress_ = 0;
    QString suggestedType_, suggestedDeclarations_;
    std::optional<CallSpec> lastCall_, reference_;
    bool callInputError_ = false; // effacer l'erreur si l'appel corrigé est simplement copié

    QPushButton* run_;
    QProgressBar* progress_;
    QLabel* verdict_;
    QLabel* detail_;
    QTableWidget* table_;

    Question question_ = Formula;
    bool running_ = false;
    bool discardResult_ = false; // le programme a changé avant la notification de fin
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
