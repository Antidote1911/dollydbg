// Outils du débogueur : registres, pile, points d'arrêt, threads.
#pragma once

class QWidget;
class Workspace;

QWidget* createRegistersTool(Workspace& ws);
QWidget* createStackTool(Workspace& ws);
QWidget* createBreakpointsTool(Workspace& ws);
QWidget* createThreadsTool(Workspace& ws);
QWidget* createCallStackTool(Workspace& ws);
QWidget* createLocalsTool(Workspace& ws);
QWidget* createPatchesTool(Workspace& ws);
QWidget* createNotesTool(Workspace& ws);
