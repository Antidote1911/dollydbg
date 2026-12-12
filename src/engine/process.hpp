// DollyDbg - accès à la mémoire d'un processus (Linux / Windows).
#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace cm {

struct ProcessInfo {
    uint32_t pid = 0;
    std::string name;
    std::string path;
};

struct MemoryRegion {
    uint64_t base = 0;
    uint64_t size = 0;
    bool readable = false;
    bool writable = false;
    bool executable = false;
    bool image = false;  // module/fichier exécutable mappé
    bool shared = false; // mappage partagé
    std::string file;    // fichier mappé (Linux) si connu
    uint64_t end() const { return base + size; }
};

struct ModuleInfo {
    std::string name;
    std::string path;
    uint64_t base = 0;
    uint64_t size = 0;
    uint64_t end() const { return base + size; }
};

class Process {
public:
    Process();
    ~Process();
    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;

    static std::vector<ProcessInfo> enumerate();
    // Recherche insensible à la casse par nom d'exécutable.
    static std::optional<uint32_t> findByName(std::string_view name);

    bool open(uint32_t pid);
    void close();
    bool isOpen() const;
    bool isAlive() const;

    uint32_t pid() const;
    const std::string& name() const;
    const std::string& path() const;
    bool is64Bit() const;
    // Mode du code à cette adresse (désassemblage). Égal à is64Bit(), sauf pour un programme Windows 32 bits sous
    // Wine : son code est en 32 bits, mais ntdll, wow64 et les bibliothèques de Wine côté Linux sont en 64 bits.
    bool codeIs64(uint64_t address) const;
    // Chiffres d'une adresse à l'affichage : 8 en 32 bits, 12 sinon (Wine WoW64 : adresses 64 bits aussi).
    int addressDigits() const;
    // Relit le nom et le programme exécuté (après un execve : script qui lance le programme, wine…).
    // Vrai si le processus exécute désormais un autre programme.
    // beforeChange permet aux lecteurs en arrière-plan de terminer avant le remplacement des descripteurs.
    bool refreshIdentity(const std::function<void()>& beforeChange = {});
    size_t pointerSize() const { return is64Bit() ? 8 : 4; }

    // Retourne le nombre d'octets effectivement lus (lecture partielle possible).
    size_t read(uint64_t address, void* buffer, size_t size) const;
    bool readExact(uint64_t address, void* buffer, size_t size) const { return read(address, buffer, size) == size; }
    template <class T> std::optional<T> readValue(uint64_t address) const
    {
        T v{};
        if (!readExact(address, &v, sizeof(T))) return std::nullopt;
        return v;
    }
    std::optional<uint64_t> readPointer(uint64_t address) const;
    // Écrit, y compris dans les pages en lecture seule (code).
    bool write(uint64_t address, const void* buffer, size_t size);
    // Sans passer par le débogueur attaché (octets réels, int3 compris).
    size_t readRaw(uint64_t address, void* buffer, size_t size) const;
    bool writeRaw(uint64_t address, const void* buffer, size_t size);
    bool write(uint64_t address, const std::vector<uint8_t>& data) { return write(address, data.data(), data.size()); }

    std::vector<MemoryRegion> regions() const;
#ifdef __linux__
    std::optional<uint64_t> codeFileOffset(uint64_t address, const std::string& path) const;
#endif
    // Liste des modules (mise en cache ~1 s).
    std::vector<ModuleInfo> modules(bool forceRefresh = false) const;
    std::optional<ModuleInfo> findModule(std::string_view name) const;
    // Module du programme lui-même : son image décompressée en mémoire (« nom.mem », Linux) si elle existe,
    // sinon le module qui porte le nom du processus.
    std::optional<ModuleInfo> mainModule() const;
    std::optional<ModuleInfo> moduleAt(uint64_t address) const;
    // "module+offset" si l'adresse est dans un module, sinon hexadécimal.
    std::string describeAddress(uint64_t address) const;

    // Réserve 'size' octets lisibles, inscriptibles et exécutables dans le processus, si possible à
    // moins de 2 Gio de 'nearAddress' (sauts rel32 depuis le code du jeu). Linux : appel mmap exécuté par le
    // processus lui-même (ptrace) ; Windows : VirtualAllocEx.
    std::optional<uint64_t> allocate(size_t size, uint64_t nearAddress = 0);
    bool release(uint64_t address, size_t size);
    // Appelle la fonction 'function' du processus (convention System V, 6 arguments au plus) depuis son
    // thread principal et renvoie rax. Linux 64 bits uniquement (ptrace) ; le débogueur intégré doit être détaché.
    std::optional<uint64_t> callFunction(uint64_t function, const std::array<uint64_t, 6>& args, std::string* error);

    bool suspend();
    bool resume();
    bool isSuspended() const;

    // Symboles définis par l'utilisateur / scripts (registersymbol).
    void registerSymbol(const std::string& name, uint64_t address);
    void unregisterSymbol(const std::string& name);
    std::optional<uint64_t> symbol(const std::string& name) const;

    std::string lastError() const;

    struct Impl;

private:
    std::vector<ModuleInfo> platformModules() const;
    void detectWineBitness();
    std::unique_ptr<Impl> d;
};

// Message expliquant comment obtenir les droits nécessaires.
std::string permissionHint();

} // namespace cm
