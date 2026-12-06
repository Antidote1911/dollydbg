// Outils fournis avec Dollydebug. Un nouvel outil = une entrée ici (et un panneau dans le menu Affichage).
#include "analysistools.h"
#include "cheattools.h"
#include "codetools.h"
#include "consoletool.h"
#include "debugtools.h"
#include "graphtool.h"
#include "historytool.h"
#include "processtools.h"
#include "toolregistry.h"

#include <QCoreApplication>

namespace tools {

void registerBuiltins()
{
    auto tr = [](const char* s) { return QCoreApplication::translate("tools", s); };
    const QString debug = tr("Débogage"), analysis = tr("Analyse"), memory = tr("Mémoire"), process = tr("Processus"), cheat = tr("Triche");
    add({"cpu", tr("CPU"), "cpu", debug, [](Workspace& ws) { return new CpuTool(ws); }});
    add({"registers", tr("Registres"), "registers", debug, createRegistersTool});
    add({"stack", tr("Pile"), "stack", debug, createStackTool});
    add({"breakpoints", tr("Points d'arrêt"), "breakpoints", debug, createBreakpointsTool});
    add({"callstack", tr("Pile d'appels"), "callstack", debug, createCallStackTool});
    add({"threads", tr("Threads"), "threads", debug, createThreadsTool});
    add({"functions", tr("Fonctions"), "function", analysis, [](Workspace& ws) { return new FunctionsTool(ws); }});
    add({"strings", tr("Chaînes"), "string", analysis, [](Workspace& ws) { return new StringsTool(ws); }});
    add({"results", tr("Résultats"), "results", analysis, [](Workspace& ws) { return new ResultsTool(ws); }});
    add({"graph", tr("Graphe"), "graph", analysis, createGraphTool});
    add({"hex", tr("Hexa"), "hex", memory, [](Workspace& ws) { return new HexTool(ws); }});
    add({"memorymap", tr("Carte mémoire"), "memory", memory, createMemoryMapTool});
    add({"modules", tr("Modules"), "modules", process, createModulesTool});
    add({"patches", tr("Patchs"), "patch", memory, createPatchesTool});
    add({"notes", tr("Notes"), "note", process, createNotesTool});
    add({"log", tr("Journal"), "log", process, createLogTool});
    add({"console", tr("Console Lua"), "console", process, createConsoleTool});
    add({"scanner", tr("Recherche de valeurs"), "search", cheat, [](Workspace& ws) { return new ScannerTool(ws); }});
    add({"cheattable", tr("Table de triche"), "table", cheat, [](Workspace& ws) { return new CheatTableTool(ws); }});
    add({"speedhack", tr("Speedhack"), "speed", cheat, createSpeedhackTool});
    add({"history", tr("Historique des valeurs"), "history", cheat, createHistoryTool});
}

} // namespace tools
