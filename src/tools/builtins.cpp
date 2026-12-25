// Outils fournis avec DollyDbg. Un nouvel outil = une entrée ici (et un panneau dans le menu Affichage).
#include "analysistools.h"
#include "classestool.h"
#include "assistanttool.h"
#include "cheattools.h"
#include "codetools.h"
#include "consoletool.h"
#include "debugtools.h"
#include "decompilertool.h"
#include "graphtool.h"
#include "hextools.h"
#include "historytool.h"
#include "labtool.h"
#include "importstool.h"
#include "processtools.h"
#include "sourcetool.h"
#include "watchestool.h"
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
    add({"locals", tr("Variables locales"), "locals", debug, createLocalsTool});
    add({"watches", tr("Expressions"), "inspect", debug, [](Workspace& ws) { return new WatchesTool(ws); }});
    add({"source", tr("Code source"), "file", debug, [](Workspace& ws) { return new SourceTool(ws); }});
    add({"threads", tr("Threads"), "threads", debug, createThreadsTool});
    add({"calltree", tr("Arbre des appels"), "callstack", analysis, createCallTreeTool});
    add({"functions", tr("Fonctions"), "function", analysis, [](Workspace& ws) { return new FunctionsTool(ws); }});
    add({"strings", tr("Chaînes"), "string", analysis, [](Workspace& ws) { return new StringsTool(ws); }});
    add({"classes", tr("Classes"), "struct", analysis, [](Workspace& ws) { return new ClassesTool(ws); }});
#ifdef Q_OS_LINUX
    add({"programstudy", tr("Étude Ghidra"), "analysis", analysis, createProgramStudyTool});
#endif
    add({"imports", tr("Imports et exports"), "library", analysis, [](Workspace& ws) { return new ImportsTool(ws); }});
    add({"results", tr("Résultats"), "results", analysis, [](Workspace& ws) { return new ResultsTool(ws); }});
    add({"graph", tr("Graphe"), "graph", analysis, createGraphTool});
    add({"decompiler", tr("Décompilateur"), "decompiler", analysis, createDecompilerTool});
    add({"lab", tr("Labo"), "lab", analysis, createLabTool});
    add({"hex", tr("Hexa (mémoire)"), "hex", memory, createHexMemoryTool});
    add({"heap", tr("Tas"), "memory", memory, createHeapTool});
    add({"memorydiff", tr("Comparer la mémoire"), "compare", memory, createMemoryDiffTool});
    add({"memorymap", tr("Carte mémoire"), "memory", memory, createMemoryMapTool});
    add({"modules", tr("Modules"), "modules", process, createModulesTool});
    add({"patches", tr("Patchs"), "patch", memory, createPatchesTool});
    add({"notes", tr("Notes"), "note", process, createNotesTool});
    add({"log", tr("Journal"), "log", process, createLogTool});
    add({"output", tr("Sortie du programme"), "output", process, createOutputTool});
    add({"console", tr("Console Lua"), "console", process, createConsoleTool});
    add({"assistant", tr("Assistant"), "assistant", process, createAssistantTool});
    add({"scanner", tr("Recherche de valeurs"), "search", cheat, [](Workspace& ws) { return new ScannerTool(ws); }});
    add({"cheattable", tr("Table de triche"), "table", cheat, [](Workspace& ws) { return new CheatTableTool(ws); }});
    add({"speedhack", tr("Speedhack"), "speed", cheat, createSpeedhackTool});
    add({"history", tr("Historique des valeurs"), "history", cheat, createHistoryTool});
    const QString hexGroup = tr("Éditeur hexa");
    add({"hexfiles", tr("Fichiers hexa"), "file", hexGroup, createHexFilesTool});
    add({"inspector", tr("Inspecteur de données"), "inspect", hexGroup, createInspectorTool});
    add({"templates", tr("Modèles"), "template", hexGroup, createTemplatesTool});
    add({"bookmarks", tr("Signets"), "bookmark", hexGroup, createBookmarksTool});
    add({"hexsearch", tr("Rechercher (hexa)"), "search", hexGroup, createHexSearchTool});
    add({"hexinfo", tr("Informations"), "info", hexGroup, createHexInfoTool});
    add({"hexcompare", tr("Comparer"), "compare", hexGroup, createHexCompareTool});
    add({"hexreport", tr("Reporter des changements"), "patch", hexGroup, createHexReportTool});
}

} // namespace tools
