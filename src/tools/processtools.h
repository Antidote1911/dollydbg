// Outils « processus » : modules, carte mémoire, journal.
#pragma once

class QWidget;
class Workspace;

QWidget* createModulesTool(Workspace& ws);
QWidget* createHeapTool(Workspace& ws);
QWidget* createMemoryDiffTool(Workspace& ws);
QWidget* createMemoryMapTool(Workspace& ws);
QWidget* createLogTool(Workspace& ws);
QWidget* createOutputTool(Workspace& ws);
