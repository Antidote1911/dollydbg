// Contenu d'un gros fichier modifiable sans le charger : une suite de morceaux qui renvoient soit au fichier
// sur le disque, soit à des octets saisis. Interne à l'éditeur hexadécimal (voir FileSource).
//
// L'arbre est immuable : chaque modification en crée un nouveau qui partage presque tout avec l'ancien. Garder
// une version (recherche en arrière-plan, suppression de plusieurs Gio à annuler) ne coûte qu'un pointeur.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <vector>

namespace hex {

// Octets immuables, lisibles depuis plusieurs fils à la fois.
class ByteStore {
public:
    virtual ~ByteStore() = default;
    // Octets lus à partir de 'offset' (moins que 'n' : fin ou erreur de lecture).
    virtual size_t read(uint64_t offset, uint8_t* out, size_t n) const = 0;
};

class MemoryStore final : public ByteStore {
public:
    explicit MemoryStore(std::vector<uint8_t> data) : data_(std::move(data)) {}
    size_t read(uint64_t offset, uint8_t* out, size_t n) const override;

private:
    std::vector<uint8_t> data_;
};

// Fichier gardé ouvert : sous ce descripteur, l'ancien contenu reste lisible même après le remplacement du
// fichier par un enregistrement (l'annulation continue donc de fonctionner).
class DiskStore final : public ByteStore {
public:
    static std::shared_ptr<DiskStore> open(const std::filesystem::path& path);
    ~DiskStore() override;
    DiskStore(const DiskStore&) = delete;
    DiskStore& operator=(const DiskStore&) = delete;
    size_t read(uint64_t offset, uint8_t* out, size_t n) const override;
    uint64_t size() const { return size_; } // à l'ouverture
    // Vrai si 'path' désigne toujours ce fichier (ni remplacé, ni redimensionné).
    bool isStill(const std::filesystem::path& path) const;

private:
    DiskStore() = default;
#ifdef _WIN32
    void* handle_ = nullptr;
#else
    int fd_ = -1;
#endif
    uint64_t size_ = 0;
};

// Remplace des octets d'un fichier existant, sans changer sa taille.
struct Patch {
    uint64_t offset = 0;
    std::vector<uint8_t> bytes;
};
enum class PatchResult { Done, Refused, Failed }; // Refused : rien n'a été écrit
PatchResult patchFile(const std::filesystem::path& path, const std::vector<Patch>& patches);

struct PieceNode;
using PieceTree = std::shared_ptr<const PieceNode>;
struct PieceNode {
    std::shared_ptr<const ByteStore> store;
    uint64_t offset = 0, length = 0; // dans 'store'
    uint64_t total = 0;              // longueur du sous-arbre
    uint32_t priority = 0;
    PieceTree left, right;
};

namespace pieces {
inline uint64_t length(const PieceTree& t) { return t ? t->total : 0; }
PieceTree make(std::shared_ptr<const ByteStore> store, uint64_t offset, uint64_t length);
PieceTree join(const PieceTree& a, const PieceTree& b);
std::pair<PieceTree, PieceTree> split(const PieceTree& t, uint64_t at);
PieceTree slice(const PieceTree& t, uint64_t at, uint64_t n);
// Octets lus sans trou depuis 'at' ; le reste est mis à zéro. 'ok' : un booléen par octet lisible.
size_t read(const PieceTree& t, uint64_t at, uint8_t* out, size_t n, std::vector<bool>* ok = nullptr);
// Morceaux dans l'ordre, avec leur position dans le contenu ; 'visit' renvoie faux pour arrêter.
bool each(const PieceTree& t, const std::function<bool(uint64_t at, const PieceNode&)>& visit, uint64_t base = 0);
} // namespace pieces

} // namespace hex
