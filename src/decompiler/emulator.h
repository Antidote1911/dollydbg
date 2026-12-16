// Exécution simulée : le code du programme est exécuté par DollyDbg, instruction par instruction, d'après leur description
// par Ghidra. Le programme n'est ni lancé, ni arrêté, ni modifié ; les écritures restent dans une copie. Processus du
// moteur seulement (decompilerprocess.h) ; Emulation en est le côté débogueur.
#pragma once

#include <QJsonObject>

// Question : {"emulate": [essai…], "bits", "windows", "arena": zone libre de emulation::kArena octets, "steps", "ms"}.
// Essai : {"function", "args": [nombre…], "buffers": [[adresse, base64]…], "registers": [[nom, valeur]…]}, ou
// {"before": [[début, fin]…], "call", "function"} : les instructions de ces zones préparent les arguments, puis l'appel est exécuté.
// {"walk": [début, fin]} : le corps de cette fonction, ses boucles exécutées pour de vrai ; textes [adresse, texte, place, où].
// Le moteur demande {"need": "bytes", "at", "size"} et {"need": "name", "at"} (nom de la fonction appelée).
// Réponse : {"runs": [{"status", "result", "steps", "pc", "at", "what", "text", "texts": [[adresse, texte, place]…],
// "changes": [[adresse, base64]…]}…]} ; moins d'essais que demandé si le temps est écoulé.
QJsonObject emulate(const QJsonObject& question);

// Résolution (solveur Z3) : {"solve": {"function", "args": [nombre…], "input": position de l'entrée parmi les arguments,
// "size": longueur au plus, "start": base64, "printable", "goal": adresse à atteindre (0 : la fonction rend autre chose
// que 0), "avoid": [adresse…], "runs", "bits": taille du résultat}, "bits", "windows", "arena", "steps", "ms"}.
// Réponse : {"status": solved, exhausted, limit, "input": base64, "runs", "steps", "lost", "stops": {statut: nombre}}, ou
// {"error"}. L'entrée est d'abord essayée telle quelle, puis chaque saut qui en dépend est retourné par Z3.
QJsonObject solveInput(const QJsonObject& question);
bool solverAvailable();

namespace emulation {
// Zone propre aux essais. Son début n'est pas lisible : adresse de retour, et registres de valeur inconnue.
constexpr uint64_t kArena = 0x2000000, kStack = 0x10000, kStackEnd = 0x1e0000, kThread = 0x1f0000, kBuffers = 0x200000, kHeap = 0x800000;
} // namespace emulation
