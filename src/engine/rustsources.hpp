// Programmes Rust : chaque « panic » possible (indice hors limites, unwrap, division…) garde dans le programme, même sans
// symboles, le fichier source et la ligne d'où il part. De quoi situer les fonctions qui s'y réfèrent et séparer le code
// du programme de celui des bibliothèques.
#pragma once

#include "analysis.hpp"

namespace cm {

struct RustFunctions {
    size_t located = 0; // fonctions du programme situées dans leur fichier source
    size_t library = 0; // fonctions de bibliothèque (AnalyzedFunction::library)
    uint64_t mainStart = 0; // fonction main du programme, que celle du C lance
};

// Remplit AnalyzedFunction::source et library, nomme les fonctions sans nom d'après leur source (« app.rs:212 »). Sans
// effet sur un programme qui n'est pas écrit en Rust.
RustFunctions locateRustFunctions(const Process& process, ModuleAnalysis& analysis);

// Emplacement d'un fichier source d'après le chemin écrit par rustc.
struct RustSource {
    enum Kind { Unknown, Program, Library } kind = Unknown;
    std::string library; // « egui 0.31.1 », « Rust std »
    std::string file;    // « app.rs », « egui/context.rs », « core/str/mod.rs »
};
RustSource rustSource(std::string_view path);

} // namespace cm
