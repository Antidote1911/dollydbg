// Moteur de décompilation de Ghidra dans un processus à part : « dollydbg --decompiler-engine ». Un plantage ou une
// fonction sans fin n'atteint donc pas le débogueur, qui n'a qu'à relancer le processus.
//
// Échanges sur l'entrée et la sortie standard, un objet JSON par ligne. Le débogueur demande une fonction ; le moteur
// demande à son tour ce qui lui manque (« need » : bytes, symbol, type) avant de rendre le C.
#pragma once

inline constexpr char kDecompilerEngineOption[] = "--decompiler-engine";
int runDecompilerProcess();
