// Outils « code » : désassembleur (CPU) et vue hexadécimale, chacun avec sa barre « Aller à ».
#pragma once

#include <QWidget>

#include <cstdint>

class DisasmView;
class HexView;
class QLineEdit;
class Workspace;

class CpuTool : public QWidget {
public:
    explicit CpuTool(Workspace& ws, QWidget* parent = nullptr);
    DisasmView* view() const { return view_; }

private:
    void gotoExpression();
    void onDebugEvent();
    void needAnalysis(uint64_t address);
    Workspace& ws_;
    DisasmView* view_;
    QLineEdit* goto_;
};

class HexTool : public QWidget {
public:
    explicit HexTool(Workspace& ws, QWidget* parent = nullptr);

private:
    Workspace& ws_;
    HexView* view_;
    QLineEdit* goto_;
};
