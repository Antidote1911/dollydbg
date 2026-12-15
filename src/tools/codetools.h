// Outil « code » : désassembleur (CPU) avec sa barre « Aller à ».
#pragma once

#include <QWidget>

#include <cstdint>

class DisasmView;
class QLineEdit;
class Workspace;

class CpuTool : public QWidget {
public:
    explicit CpuTool(Workspace& ws, QWidget* parent = nullptr);
    DisasmView* view() const { return view_; }

private:
    void gotoExpression();
    void onDebugEvent(bool followIp = true);
    void needAnalysis(uint64_t address);
    Workspace& ws_;
    DisasmView* view_;
    QLineEdit* goto_;
};
