// DollyDbg - noms de fonctions des programmes Delphi et C++Builder, retrouvés dans la RTTI du module.
//
// Un programme Delphi n'a d'ordinaire ni PDB ni exports, mais chaque classe garde sa table de méthodes
// virtuelles (VMT) et sa RTTI dans l'image : nom de la classe, unit, classe parente, méthodes publiées et
// (Delphi 2010+) publiques avec leur nom, méthodes dynamiques et gestionnaires de messages. Ces tables
// sont lues dans l'image telle qu'elle est chargée (donc aussi sous Wine/Proton, et malgré l'ASLR).
//
// Une VMT se reconnaît à son premier champ, vmtSelfPtr, qui pointe sur la VMT elle-même. La taille de
// l'en-tête placé avant la VMT dépend du compilateur, en nombre de pointeurs :
//   19 : Delphi 3 à 2007 (pas de Equals / GetHashCode / ToString) ;
//   22 : Delphi 2009 et suivants ;
//   25 : idem, plus trois emplacements CPP_ABI (TObject compatible C++Builder ; ex. Delphi XE3 64 bits).
// Elle est détectée en comptant les VMT trouvées pour chaque taille ; il faut trouver TObject (sans
// parent) pour que le module soit reconnu comme Delphi.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace cm {

class Process;

// Image d'un module PE, sections replacées à leur adresse virtuelle (octets absents : zéros).
struct PeImageView {
    uint64_t base = 0;                                // adresse de chargement (ou ImageBase pour un fichier)
    unsigned pointerSize = 0;                         // 4 ou 8
    std::vector<uint8_t> bytes;                       // [base, base + bytes.size())
    std::vector<std::pair<uint64_t, uint64_t>> code;  // plages exécutables [début, fin)
};

// Image du module PE chargé à 'base' dans le processus.
std::optional<PeImageView> peImageFromProcess(const Process& proc, uint64_t base);
// Image d'un fichier PE (analyse hors ligne, tests), à son ImageBase.
std::optional<PeImageView> peImageFromFile(const std::string& path, std::string* error = nullptr);

struct DelphiClass {
    uint64_t vmt = 0;
    uint64_t parentVmt = 0; // 0 : TObject ou parent hors du module (paquet .bpl)
    int32_t instanceSize = 0;
    std::string name, unit; // unit vide si la RTTI de la classe ne la donne pas
};

struct DelphiFunction {
    uint64_t address = 0;
    std::string name; // TClasse.Methode, TClasse.virt_0x58, TClasse.msg_0x0010…
    bool exact = false; // nom réel tiré de la RTTI (sinon : emplacement virtuel ou dynamique)
};

struct DelphiInfo {
    unsigned pointerSize = 0;
    unsigned headerSlots = 0; // 19, 22 ou 25
    std::vector<DelphiClass> classes;      // triées par adresse de VMT
    std::vector<DelphiFunction> functions; // triées par adresse, une par adresse
};

// RTTI Delphi de l'image ; vide si ce n'est pas un module Delphi / C++Builder.
std::optional<DelphiInfo> delphiRtti(const PeImageView& image);

} // namespace cm
