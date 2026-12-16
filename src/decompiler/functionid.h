// Fonctions de bibliothèque reconnues dans un programme sans symboles : portage de « Function ID » de Ghidra
// (FidProgramSeeker), sur ses bases des bibliothèques de Visual Studio. Processus du moteur seulement
// (decompilerprocess.h) ; FunctionFinder en est le côté débogueur.
#pragma once

#include <QJsonObject>

// Question : {"functions": [[début, 1 s'il faut la nommer]…], "bits", "image": [début, fin], "tables": [[jmp, [cibles]]…]}.
// Les octets sont demandés par morceaux : {"need": "bytes", "at", "size"}.
// Réponse : {"names": [[début, nom, bibliothèques, note]…]}, ou {"prints": [[début, instructions, empreinte, constantes,
// empreinte précise]…]} si la question contient "prints".
QJsonObject identifyFunctions(const QJsonObject& question);
