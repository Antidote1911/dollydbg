// Éditeur hexadécimal, partie sans interface : sources de données (fichier, mémoire d'un processus),
// historique d'annulation, recherche, inspecteur de données, sommes de contrôle, entropie et types de
// fichiers. Inspiré de 010 Editor et d'ImHex (fonctions), écrit pour DollyDbg (GPL-3).
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cm {
class Process;
}

namespace hex {

struct PieceNode; // piecetree.hpp
class DiskStore;

// Extrait d'un document gardé sans être copié (grosse suppression à annuler).
struct Clip;

// ====================================================================== sources de données

// Une suite d'octets adressable : un fichier (décalages 0..size) ou la mémoire d'un processus (adresses).
class ByteSource {
public:
    virtual ~ByteSource() = default;
    // Premier décalage valide et taille de l'espace (la mémoire : tout l'espace d'adressage).
    virtual uint64_t base() const = 0;
    virtual uint64_t size() const = 0;
    // Octets lus (0 au premier octet illisible) ; 'ok' (optionnel) : un booléen par octet lisible.
    virtual size_t read(uint64_t offset, uint8_t* out, size_t n, std::vector<bool>* ok = nullptr) const = 0;
    virtual bool write(uint64_t offset, const uint8_t* data, size_t n, std::string* error) = 0;
    // Insertion et suppression (fichier seulement).
    virtual bool resizable() const { return false; }
    virtual bool insert(uint64_t, const uint8_t*, size_t, std::string* error)
    {
        if (error) *error = "taille fixe";
        return false;
    }
    virtual bool erase(uint64_t, size_t, std::string* error)
    {
        if (error) *error = "taille fixe";
        return false;
    }
    virtual bool readOnly() const { return false; }
    // Extrait de [offset, offset + n) à remettre plus tard, ou nul si la source ne sait que copier des octets.
    virtual std::shared_ptr<const Clip> clip(uint64_t, uint64_t) { return nullptr; }
    virtual bool insertClip(uint64_t, const std::shared_ptr<const Clip>&, std::string* error)
    {
        if (error) *error = "taille fixe";
        return false;
    }
    // Plages lisibles (la mémoire : régions ; un fichier : une seule plage).
    struct Range {
        uint64_t begin = 0, end = 0;
    };
    virtual std::vector<Range> ranges() const { return {{base(), base() + size()}}; }
    virtual int addressDigits() const { return 8; }
    virtual std::string name() const = 0;
    uint64_t end() const { return base() + size(); }
    bool readExact(uint64_t offset, void* out, size_t n) const { return read(offset, static_cast<uint8_t*>(out), n) == n; }
};

// Avancement de 0 à 1 ; renvoyer faux pour arrêter.
using Progress = std::function<bool(double)>;

// Fichier modifiable, enregistré à la demande. Jusqu'à 'threshold' octets il est chargé en mémoire ; au-delà,
// seules les modifications le sont et le reste est lu sur le disque au besoin.
class FileSource : public ByteSource {
public:
    static constexpr uint64_t kStreamThreshold = 256ull << 20;
    static std::unique_ptr<FileSource> open(const std::string& path, std::string* error, bool readOnly = false,
                                            uint64_t threshold = kStreamThreshold);
    static std::unique_ptr<FileSource> fromBytes(std::string name, std::vector<uint8_t> data);
    uint64_t base() const override { return 0; }
    uint64_t size() const override;
    size_t read(uint64_t offset, uint8_t* out, size_t n, std::vector<bool>* ok = nullptr) const override;
    bool write(uint64_t offset, const uint8_t* data, size_t n, std::string* error) override;
    bool resizable() const override { return !readOnly_; }
    bool insert(uint64_t offset, const uint8_t* data, size_t n, std::string* error) override;
    bool erase(uint64_t offset, size_t n, std::string* error) override;
    std::shared_ptr<const Clip> clip(uint64_t offset, uint64_t n) override;
    bool insertClip(uint64_t offset, const std::shared_ptr<const Clip>& clip, std::string* error) override;
    bool readOnly() const override { return readOnly_; }
    // Lu sur le disque au besoin (gros fichier).
    bool streamed() const { return streamed_; }
    // État actuel, figé : lisible depuis un autre fil pendant que le document est modifié ou fermé.
    std::shared_ptr<const ByteSource> snapshot() const;
    int addressDigits() const override;
    std::string name() const override;
    const std::string& path() const { return path_; }
    // Gros fichier dont la taille n'a pas changé : seuls les octets modifiés sont écrits, sur place. Sinon une
    // copie complète remplace le fichier ; arrêtée par 'progress', elle échoue sans message.
    bool save(std::string* error, const Progress& progress = {});
    bool saveAs(const std::string& path, std::string* error, const Progress& progress = {});
    const std::vector<uint8_t>& bytes() const { return data_; } // vide pour un gros fichier

private:
    bool check(uint64_t offset, uint64_t n, std::string* error) const;
    std::optional<bool> saveInPlace(std::string* error);
    std::string path_, name_;
    std::vector<uint8_t> data_;
    std::shared_ptr<const PieceNode> tree_; // gros fichier : contenu
    std::shared_ptr<DiskStore> disk_;       // et le fichier d'où viennent les octets non modifiés
    std::vector<std::weak_ptr<const Clip>> clips_;
    bool streamed_ = false;
    bool readOnly_ = false;
};

// Mémoire d'un processus ouvert (lecture et écriture directes, adresses absolues).
class ProcessSource : public ByteSource {
public:
    explicit ProcessSource(cm::Process& proc) : proc_(proc) {}
    uint64_t base() const override { return 0; }
    uint64_t size() const override;
    size_t read(uint64_t offset, uint8_t* out, size_t n, std::vector<bool>* ok = nullptr) const override;
    bool write(uint64_t offset, const uint8_t* data, size_t n, std::string* error) override;
    std::vector<Range> ranges() const override;
    int addressDigits() const override;
    std::string name() const override;
    cm::Process& process() const { return proc_; }

private:
    cm::Process& proc_;
};

// ====================================================================== historique

// Modifications d'une source, annulables (Ctrl+Z / Ctrl+Y). Garde aussi les octets modifiés depuis
// l'ouverture (ou le dernier enregistrement) pour les colorer.
class EditHistory {
public:
    explicit EditHistory(ByteSource& src) : src_(src) {}
    // 'merge' : fusionne avec la modification précédente si elle porte sur les mêmes octets (saisie d'un
    // octet quartet par quartet : une seule annulation).
    bool overwrite(uint64_t offset, const std::vector<uint8_t>& bytes, std::string* error, bool merge = false);
    bool insert(uint64_t offset, const std::vector<uint8_t>& bytes, std::string* error);
    bool erase(uint64_t offset, uint64_t length, std::string* error);
    // Plusieurs modifications annulées en une fois (remplacer tout, remplir…).
    void beginGroup();
    void endGroup();
    bool canUndo() const { return !undo_.empty(); }
    bool canRedo() const { return !redo_.empty(); }
    // Décalage de la modification défaite ou refaite (pour y placer le curseur).
    std::optional<uint64_t> undo(std::string* error);
    std::optional<uint64_t> redo(std::string* error);
    bool modified(uint64_t offset) const;
    // Modifié depuis l'ouverture ou le dernier enregistrement (tout annuler revient à « non modifié »).
    bool dirty() const { return !savedReachable_ || undo_.size() != savedDepth_; }
    void markSaved();
    void clear(); // oublie tout (autre processus ouvert)
    uint64_t modifiedCount() const { return modifiedCount_; }
    uint64_t contentRevision() const { return contentRevision_; }
    ByteSource& source() { return src_; }
    // Appelé après chaque modification (y compris annulation) ; une seule fois pour un groupe.
    std::function<void()> changed;

private:
    enum class Kind { Overwrite, Insert, Erase };
    struct Step {
        Kind kind;
        uint64_t offset;
        std::vector<uint8_t> before, after;
        std::shared_ptr<const Clip> clip; // grosse suppression : remplace 'before'
        uint64_t clipLength = 0;
    };
    struct Entry {
        std::vector<Step> steps;
    };
    bool apply(const Step& s, bool forward, std::string* error);
    void mark(const Step& s, bool forward);
    void markRange(uint64_t begin, uint64_t end, bool on);
    void push(Step s);
    void notify();
    ByteSource& src_;
    uint64_t contentRevision_ = 0;
    std::vector<Entry> undo_, redo_;
    int group_ = 0;
    bool groupChanged_ = false;
    size_t savedDepth_ = 0;      // taille de la pile d'annulation au dernier enregistrement
    bool savedReachable_ = true; // faux : l'état enregistré a été défait puis remplacé
    // Plages modifiées [début, fin), disjointes (insertion : décalage des suivantes non suivi).
    std::map<uint64_t, uint64_t> modified_;
    uint64_t modifiedCount_ = 0;
};

// ====================================================================== recherche

enum class SearchKind { Hex, Text, TextUtf16, Integer, Float, Double };

struct SearchQuery {
    SearchKind kind = SearchKind::Hex;
    std::string text;      // motif hexa (?? et ? jokers), texte, nombre
    bool caseSensitive = false;
    bool bigEndian = false;
    int intSize = 4;       // 1, 2, 4, 8 octets pour Integer
};

// Motif compilé : octets et masque (0xFF = octet exact, 0xF0 / 0x0F = quartet, 0 = joker).
struct Pattern {
    std::vector<uint8_t> bytes, mask;
    bool caseInsensitive = false; // texte ASCII
    bool empty() const { return bytes.empty(); }
};
std::optional<Pattern> compilePattern(const SearchQuery& q, std::string* error);
bool matchAt(const Pattern& p, const uint8_t* data);

// Recherche dans la source (plages lisibles), en avant ou en arrière à partir de 'from' (exclu en
// arrière). 'cancel' : arrêt demandé ; 'limit' : nombre maximal de résultats (findAll).
std::optional<uint64_t> findNext(const ByteSource& src, const Pattern& p, uint64_t from, bool backward = false,
                                 const std::function<bool()>& cancel = {});
std::vector<uint64_t> findAll(const ByteSource& src, const Pattern& p, uint64_t begin, uint64_t end,
                              size_t limit = 100000, const std::function<bool()>& cancel = {});

// ====================================================================== inspecteur de données

struct Inspected {
    std::string id;     // identifiant stable (u32, f32…) ; l'interface en donne le libellé
    std::string value;  // valeur, vide si les octets manquent
    int size = 0;       // octets lus (0 : variable)
    bool editable = false;
};
// Interprétations des octets à 'offset' (petit-boutiste sauf 'bigEndian') ; 'hexInts' : entiers en hexa.
std::vector<Inspected> inspect(const ByteSource& src, uint64_t offset, bool bigEndian, bool hexInts);
// Encode une valeur saisie pour l'interprétation 'id' (u8…i64, f16, f32, f64, bin, char, leb…).
std::optional<std::vector<uint8_t>> encodeValue(const std::string& id, const std::string& text, bool bigEndian,
                                                std::string* error);

// ====================================================================== informations et sommes

uint32_t crc32(const uint8_t* data, size_t n, uint32_t crc = 0);
uint32_t adler32(const uint8_t* data, size_t n, uint32_t adler = 1);
double entropy(const uint8_t* data, size_t n); // 0..8 bits par octet

struct FileType {
    std::string name, mime;
};
// Type de fichier reconnu à ses premiers octets (« nombres magiques »).
std::optional<FileType> detectType(const uint8_t* data, size_t n);

// ====================================================================== formats de copie

enum class CopyFormat { Hex, HexSpaced, CArray, Python, Base64, Text, Rust, Java };
std::string formatBytes(const std::vector<uint8_t>& bytes, CopyFormat f);
// Texte collé : hexa (espaces, 0x, virgules acceptés) ; nullopt s'il ne s'agit pas d'hexa.
std::optional<std::vector<uint8_t>> parseHexBytes(std::string_view text);

std::string hex2(uint8_t b);

} // namespace hex
