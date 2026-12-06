// Tampon d'instantané mémoire du scanner : en RAM, ou dans un fichier temporaire mappé quand
// l'instantané est trop gros (scan « valeur initiale inconnue » d'un jeu de plusieurs Go).
// Les pages d'un fichier mappé appartiennent au cache disque : le noyau peut les évacuer sous
// pression mémoire au lieu de pousser la machine dans le swap.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace cm {

class SnapBuf {
public:
    SnapBuf() = default;
    ~SnapBuf() { release(); }
    SnapBuf(SnapBuf&& o) noexcept { swap(o); }
    SnapBuf& operator=(SnapBuf&& o) noexcept
    {
        if (this != &o) {
            release();
            swap(o);
        }
        return *this;
    }
    SnapBuf(const SnapBuf&) = delete;
    SnapBuf& operator=(const SnapBuf&) = delete;

    // Alloue `size` octets (contenu indéfini). onDisk : fichier temporaire mappé ; si le disque
    // est indisponible ou plein, repli silencieux sur la RAM. Renvoie false s'il n'y a plus de mémoire.
    bool allocate(size_t size, bool onDisk);
    // Réduit la taille logique (lecture partielle) sans réallouer.
    void shrink(size_t size)
    {
        if (size < size_) size_ = size;
    }
    void release();

    uint8_t* data() { return ptr_; }
    const uint8_t* data() const { return ptr_; }
    size_t size() const { return size_; }
    bool onDisk() const { return mapped_; }

    // Dossier des fichiers temporaires (jamais un tmpfs, qui vit en RAM). Vide si aucun ne convient.
    // Ordre : $CHEATMAGIC_TMPDIR, $XDG_CACHE_HOME/cheatmagic, ~/.cache/cheatmagic, /var/tmp ;
    // sous Windows, le dossier temporaire de l'utilisateur.
    static std::string spillDirectory();

private:
    uint8_t* ptr_ = nullptr;
    size_t size_ = 0, cap_ = 0;
    bool mapped_ = false;
#ifdef _WIN32
    void* file_ = nullptr;
    void* mapping_ = nullptr;
#endif
    void swap(SnapBuf& o) noexcept;
};

} // namespace cm
