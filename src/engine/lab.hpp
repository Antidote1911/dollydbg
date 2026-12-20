// DollyDbg - Labo : expériences sur le programme arrêté.
//
// Le processus est dupliqué (copie sur écriture) en un « modèle » figé. Chaque expérience part d'un double du modèle,
// y change quelque chose (mémoire, appel d'une fonction), le laisse tourner isolé et relève ce qui s'est passé. Le
// programme débogué, lui, n'avance pas et n'est pas modifié.
//
// Isolement : un appel système qui agirait sur l'extérieur (fichier, réseau, autre processus…) arrête l'expérience
// avant d'être exécuté ; la mémoire partagée est en lecture seule ; la durée est limitée. Seul le thread arrêté existe
// dans un double : un verrou tenu par un autre thread bloque l'expérience jusqu'à la limite de temps.
//
// Linux, programmes 64 et 32 bits, .exe sous Wine compris. Les fonctions peuvent être appelées de n'importe quel fil (elles attendent le résultat).
#pragma once

#include "labformula.hpp"
#include "process.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cm {

class DebugSession;
struct CpuRegisters;

enum class LabEnd : uint8_t {
    Returned, // la fonction est revenue (ou l'adresse d'arrêt est atteinte)
    Crashed,  // signal : LabOutcome::signal, fault
    Blocked,  // appel système refusé : LabOutcome::syscall
    Shared,   // écriture dans une mémoire partagée avec l'extérieur
    Timeout,  // durée ou nombre d'instructions dépassé
    Lost,     // clonage impossible, session terminée
};

enum class LabAbi : uint8_t { SystemV, Windows }; // en 32 bits : même pile, et labRegisterArguments

struct LabWrite {
    uint64_t address = 0;
    std::vector<uint8_t> bytes;
};

struct LabCall {
    uint64_t function = 0;
    std::vector<uint64_t> args; // programme 32 bits : un mot de 4 octets chacun
    LabAbi abi = LabAbi::SystemV;
};

struct LabLimits {
    int milliseconds = 20;        // sans trace
    int traceMilliseconds = 3000; // pas à pas
    size_t steps = 300000;
};

struct LabRun {
    std::vector<LabWrite> writes;
    std::vector<std::pair<uint8_t, uint64_t>> registers; // sans appel : famille (0 à 15, rax…r15 ; eax…esp) et valeur
    std::optional<LabCall> call; // sinon : continue depuis l'arrêt…
    uint64_t until = 0;          // … jusqu'à cette adresse
    uint64_t orUntil = 0;        // … ou celle-ci : le retour de la fonction, si un autre chemin évite 'until' (0 : aucune)
    // Pas à pas : appelé avant chaque instruction, depuis le fil du débogueur. Faux : finir sans pas à pas.
    std::function<bool(const CpuRegisters&)> onStep;
    // Non vide : seules les instructions de [stepBegin, stepEnd) sont suivies ; les appels qui en sortent sont
    // exécutés d'un trait.
    uint64_t stepBegin = 0, stepEnd = 0;
    std::vector<std::pair<uint64_t, size_t>> read; // zones relevées à la fin
    size_t readResult = 0;                         // octets relevés à l'adresse que renvoie la fonction
    bool changes = false;                          // relever la mémoire modifiée (LabOutcome::pages)
    LabLimits limits;
};

// Page de 4 Kio dont le contenu a changé pendant l'essai. 'before' tient compte des écritures demandées (LabRun::writes) :
// elles ne comptent pas comme des changements.
struct LabPage {
    uint64_t address = 0;
    std::vector<uint8_t> before, after;
};

struct LabOutcome {
    LabEnd end = LabEnd::Lost;
    uint64_t result = 0; // rax ; eax
    int signal = 0;
    uint64_t fault = 0;  // adresse fautive, ou instruction en cours
    uint64_t pc = 0;     // instruction où l'essai s'est arrêté (0 : inconnue, durée dépassée en continu)
    long syscall = -1;
    std::string syscallName; // « write »
    size_t steps = 0;
    std::vector<std::vector<uint8_t>> memory; // une entrée par zone de LabRun::read (vide : illisible)
    std::vector<uint8_t> resultMemory;
    std::array<uint64_t, 16> registers{}; // à la fin, par famille ; zéros si la durée est dépassée en continu
    std::vector<LabPage> pages;           // par adresse croissante
    std::vector<std::pair<uint64_t, uint64_t>> mapped; // avec les pages : zones de la mémoire, pour reconnaître un pointeur
    bool pagesCut = false;                // trop de pages modifiées : la suite manque
    uint64_t freedBegin = 0, freedEnd = 0; // pile rendue à la fin de l'essai : variables de fonctions terminées
};

class Lab {
public:
    // Le programme doit être arrêté. Nul et 'error' en cas d'échec.
    static std::unique_ptr<Lab> create(DebugSession& session, std::string* error);
    ~Lab();
    Lab(const Lab&) = delete;
    Lab& operator=(const Lab&) = delete;

    LabOutcome run(const LabRun& run);
    bool is64() const { return is64_; } // mode du programme
    // Programme 32 bits : ne pas chercher d'arguments en registres (voir labRegisterArguments), tout passer par la pile.
    void setStackOnly(bool on) { stackOnly_ = on; }
    size_t runs() const { return runs_; }

    // Mémoire propre aux doubles, remplie de zéros : données d'entrée, puis résultats.
    static constexpr size_t kBuffer = 1 << 20;
    uint64_t input() const { return arena_ + 0x1000; }
    uint64_t output() const { return input() + kBuffer; }
    bool read(uint64_t address, void* out, size_t n) const; // dans le modèle
    // Pendant LabRun::onStep seulement : état du double qui va exécuter l'instruction.
    bool readStep(uint64_t address, void* out, size_t n) const;
    std::optional<std::array<uint8_t, 16>> vectorStep(int index) const; // xmm0 à xmm15

private:
    Lab(DebugSession& session, uint32_t pid) : session_(session), pid_(pid) {}
    bool prepare(std::string* error);
    DebugSession& session_;
    uint32_t pid_ = 0;     // le modèle
    uint32_t running_ = 0; // le double de l'essai en cours
    bool is64_ = true;
    bool stackOnly_ = false;
    uint64_t arena_ = 0;   // première page inaccessible : sert d'adresse de retour
    uint64_t gadget_ = 0;  // une instruction syscall
    uint64_t sessionId_ = 0;
    std::vector<std::pair<uint64_t, uint64_t>> shared_; // zones partagées, protégées dans le modèle
    size_t runs_ = 0;
    std::map<uint64_t, std::vector<uint8_t>> registerArguments_; // par fonction, programmes 32 bits
};

// Programme 32 bits : registres (familles) où la fonction attend ses premiers arguments, d'après ceux qu'elle lit sans
// les avoir écrits. ecx (thiscall), ecx et edx (fastcall), ou eax, edx, ecx (fonctions internes de GCC). Vide : pile.
std::vector<uint8_t> labRegisterArguments(const Lab& lab, uint64_t function);

// Avancement de 0 à 1 ; faux : arrêter.
using LabProgress = std::function<bool(double)>;

// Deux appels de la même fonction, depuis le même modèle. Une instruction ou une transition
// appartient à A (1), à B (2) ou aux deux (3), même si elle est empruntée plusieurs fois.
struct LabPaths {
    uint64_t function = 0;
    std::map<uint64_t, uint8_t> instructions;
    std::map<std::pair<uint64_t, uint64_t>, uint8_t> edges;
    std::array<size_t, 2> steps{};
    bool truncated = false;
};
struct LabCallComparison {
    LabOutcome a, b;
    LabPaths paths;
    uint64_t effectAt = 0; // premier effet différent, hors écarts déjà présents à l'entrée
    int effectRegister = -1; // 0..15, 16 pour les drapeaux, -1 pour la mémoire
    uint64_t effectA = 0, effectB = 0;
    uint64_t branchAt = 0, goesA = 0, goesB = 0;
};
std::optional<LabCallComparison> labCompareCalls(Lab& lab, LabRun a, LabRun b, const LabProgress& progress = {});

// ---------------------------------------------------------------- quelle fonction transforme ceci en cela ?

struct LabValue {
    bool number = false;
    uint64_t value = 0;         // nombre
    std::vector<uint8_t> bytes; // sinon
};
struct LabExample {
    LabValue in, out;
};
enum class LabArg : uint8_t { Input, Length, Output, Constant };
struct LabMatch {
    uint64_t function = 0;
    std::vector<std::pair<LabArg, uint64_t>> args; // Constant : valeur
    std::vector<bool> used;                        // le résultat dépend de cet argument
    enum class Where : uint8_t { Result, ResultSwapped, Output, InPlace, Pointed } where = Where::Result;
};
// Essaie chaque fonction avec plusieurs ordres d'arguments. 'extra' : valeurs supplémentaires à essayer (clé, graine).
// Une fonction dont le résultat reste le même quand l'entrée change est écartée.
std::vector<LabMatch> labFindFunctions(Lab& lab, const std::vector<uint64_t>& functions, const std::vector<LabExample>& examples,
                                       const std::vector<uint64_t>& extra, LabAbi abi, const LabProgress& progress = {},
                                       const std::function<void(const LabMatch&)>& found = {});

// ---------------------------------------------------------------- et si… ?

struct LabWhatIf {
    LabOutcome without, with; // 'with' reste à Lost si rien n'est changé
    // Premier saut qui ne va plus au même endroit, dans [begin, end) ; 0 : même chemin, ou inconnu.
    uint64_t branchAt = 0, goesWithout = 0, goesWith = 0;
};
// Continue depuis l'arrêt sans, puis avec les changements de 'run' (writes, registers). [begin, end) : la fonction suivie.
std::optional<LabWhatIf> labWhatIf(Lab& lab, const LabRun& run, uint64_t begin, uint64_t end, const LabProgress& progress = {});

// Octets voisins différents à la fin de deux essais, la pile rendue mise à part.
struct LabDifference {
    uint64_t address = 0;
    std::vector<uint8_t> without, with;
};
// 'without' vide (LabOutcome{}) : compare 'with' à la mémoire d'avant l'essai.
std::vector<LabDifference> labDifferences(const LabOutcome& without, const LabOutcome& with, size_t limit = 500);

// Texte écrit pendant l'essai, pile rendue comprise : un texte déchiffré y reste souvent.
struct LabText {
    uint64_t address = 0;
    std::string text; // UTF-8
    bool wide = false; // UTF-16 en mémoire
};
std::vector<LabText> labTexts(const LabOutcome& outcome, size_t limit = 500);

// ---------------------------------------------------------------- où agit chaque octet ?

struct LabInfluence {
    size_t index = 0;
    uint8_t value = 0;
    uint64_t readAt = 0;   // instruction qui le lit juste avant son premier effet, sinon la première (0 : aucune)
    uint64_t effectAt = 0; // première instruction dont il change le résultat (0 : aucune)
    int effectRegister = -1;                // famille du registre touché (16 : drapeaux)
    uint64_t effectBefore = 0, effectAfter = 0;
    uint64_t branchAt = 0; // premier saut qu'il fait basculer (0 : même chemin)
    bool changesResult = false;
    // Instructions dont l'effet change avec cet octet (registre, drapeaux, valeur écrite, saut), tous essais réunis,
    // jusqu'à ce que les chemins se séparent. Par adresse croissante.
    std::vector<uint64_t> touched;
    LabOutcome outcome;    // de l'essai le plus parlant
};
struct LabInfluenceMap {
    LabOutcome base;
    std::vector<LabInfluence> bytes;
};
// 'run' décrit l'exécution de référence (onStep est ignoré) ; [address, address + size) : les octets étudiés.
std::optional<LabInfluenceMap> labInfluence(Lab& lab, const LabRun& run, uint64_t address, size_t size, const LabProgress& progress = {});

// ---------------------------------------------------------------- que calcule cette fonction ?

struct LabLaw {
    LabFormula formula;
    LabEnd end = LabEnd::Returned; // autre : la fonction n'a pas supporté les essais
    LabOutcome failure;
};
// 'arguments' entiers (1 à 3), les suivants valent 0. 'hints' : constantes lues dans son code.
LabLaw labFormula(Lab& lab, uint64_t function, int arguments, const std::vector<uint64_t>& hints, LabAbi abi, const LabProgress& progress = {});
// Valeurs immédiates des premières instructions de la fonction.
std::vector<uint64_t> labConstants(const Lab& lab, uint64_t function, size_t size);

// ---------------------------------------------------------------- quelle entrée va le plus loin ?

struct LabClimb {
    std::vector<uint8_t> input;
    std::vector<bool> decided; // octets que l'exécution a permis de choisir
    LabOutcome before, after;
    bool resultChanged = false;
};
// La fonction reçoit l'adresse de l'entrée (et sa longueur en second argument). 'length' 0 : devinée, 64 au plus.
// [begin, end) : le code dont le chemin est comparé. Ne marche que si l'exécution révèle les bons octets un par un.
std::optional<LabClimb> labClimb(Lab& lab, uint64_t function, uint64_t begin, uint64_t end, size_t length,
                                 const std::vector<uint8_t>& alphabet, LabAbi abi, const LabProgress& progress = {},
                                 const std::function<void(const LabClimb&)>& advanced = {}); // à chaque octet trouvé

// ---------------------------------------------------------------- à quoi l'entrée est-elle comparée ?

struct LabComparison {
    uint64_t at = 0; // l'instruction, ou l'appel de memcmp, strcmp…
    std::vector<uint8_t> value, expected; // côté qui dépend de l'entrée ; l'autre
    bool call = false;
    bool length = false;          // c'est la longueur de l'entrée qui est comparée (valeurs sur 8 octets)
    std::optional<size_t> offset; // 'value' est l'entrée elle-même, à partir de cet octet ; sinon elle en est calculée
    bool swapped = false;         // … ses octets étant lus à l'envers (gros-boutiste)
    std::vector<size_t> from;     // valeur calculée : les octets de l'entrée dont elle dépend…
    bool solved = false;          // … et ceux qui donnent la valeur attendue ont été trouvés
};
struct LabComparisons {
    std::vector<LabComparison> list;
    // L'entrée, où chaque valeur attendue a remplacé les octets comparés : elle passe les contrôles un à un.
    std::vector<uint8_t> input;
    std::vector<bool> decided;
    size_t unit = 1; // octets par caractère : 2 pour un texte UTF-16
    LabOutcome before, after;
    bool resultChanged = false;
};

// Fonction qui compare deux textes ou deux blocs : la nature de ses deux premiers paramètres.
enum class LabCompareSide : uint8_t {
    Bytes,    // pointeur ; la taille est le troisième argument (memcmp)
    Bounded,  // texte C, limité par le troisième argument (strncmp)
    Text,     // texte C (strcmp)
    View8,    // pointeur et taille, dans l'ordre que l'on trouve : QLatin1String, QByteArrayView
    View16,   // QStringView
    QtString, // QString de Qt 6, par référence
    StdString // std::string de libstdc++, par référence
};
struct LabCompareCall {
    LabCompareSide a = LabCompareSide::Text, b = LabCompareSide::Text;
};
// Par adresse de la fonction, de sa souche PLT, ou de la case (GOT, IAT) qui mène à elle.
using LabCompareCalls = std::map<uint64_t, LabCompareCall>;

// Texte rangé dans un objet : QString (Qt 6) ou std::string (libstdc++). Changer sa longueur demande de changer l'objet.
struct LabStringRef {
    uint64_t pointer = 0, size = 0; // adresses des deux champs
    size_t room = 0;                // caractères qui tiennent sur place
};
struct LabString {
    uint64_t data = 0;
    std::vector<uint8_t> bytes; // sans le zéro final
    size_t unit = 1;
    std::vector<LabStringRef> refs; // l'objet, et ses copies visibles depuis la pile et les registres
};
// 'address' : l'objet lui-même, ou ses caractères. Vide si rien n'y ressemble.
std::optional<LabString> labFindString(const Lab& lab, const CpuRegisters& registers, uint64_t address);

struct LabCompareSetup {
    LabRun run;           // un appel, ou la suite de l'arrêt ; sans l'entrée, que labCompare écrit
    uint64_t address = 0; // de l'entrée
    std::vector<uint8_t> input;
    size_t unit = 1;
    std::optional<size_t> lengthArgument; // rang de l'argument qui donne la longueur
    std::vector<LabStringRef> refs;
    uint64_t begin = 0, end = 0;             // la fonction dont les comparaisons sont relevées
    uint64_t moduleBegin = 0, moduleEnd = 0; // si elle ne suffit pas : le code du module, fonctions appelées comprises
    LabCompareCalls calls;
    LabAbi abi = LabAbi::SystemV;
};
std::optional<LabComparisons> labCompare(Lab& lab, const LabCompareSetup& setup, const LabProgress& progress = {});
// Octets d'un texte UTF-16 en UTF-8 ; inchangés si 'unit' vaut 1 ou si ce n'est pas du texte.
std::vector<uint8_t> labNarrow(const std::vector<uint8_t>& bytes, size_t unit);

} // namespace cm
