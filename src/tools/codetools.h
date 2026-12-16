// Outil « code » : désassembleur (CPU) avec sa barre « Aller à ».
#pragma once

#include "debugger.hpp"

#include <QWidget>

#include <cstdint>
#include <optional>
#include <utility>

namespace cm {
struct Instruction;
}
class DisasmView;
class QMenu;
class QFrame;
class QLabel;
class QPushButton;
class QStackedWidget;
class QLineEdit;
class Workspace;

class CpuTool : public QWidget {
public:
    explicit CpuTool(Workspace& ws, QWidget* parent = nullptr);
    DisasmView* view() const { return view_; }

private:
    void gotoExpression();
    void fillPlaces(QMenu* menu);
    QString currentCall(const cm::Instruction& ins);
    void onDebugEvent(bool followIp = true);
    void needAnalysis(uint64_t address);
    // Bandeau d'erreur au-dessus du code (signal reçu) : cause, adresse fautive, fonction du programme en cause.
    void updateFault();
    void updateWelcome(); // rien d'ouvert : de quoi commencer, à la place du code
    QString functionAt(uint64_t address) const;
    Workspace& ws_;
    DisasmView* view_;
    QLineEdit* goto_;
    QStackedWidget* pages_;
    QFrame* fault_;
    QLabel* faultText_;
    QPushButton* faultGoto_;
    uint64_t faultOrigin_ = 0;
    std::optional<std::pair<uint64_t, QString>> call_; // appel décrit à cet arrêt : adresse, texte
    std::optional<cm::StopEvent> stop_; // dernier arrêt
};
