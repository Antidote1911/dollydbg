#include "snapbuf.hpp"

#include <cstdlib>
#include <mutex>
#include <new>
#include <utility>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

#include <cerrno>
#endif

namespace cm {

void SnapBuf::swap(SnapBuf& o) noexcept
{
    std::swap(ptr_, o.ptr_);
    std::swap(size_, o.size_);
    std::swap(cap_, o.cap_);
    std::swap(mapped_, o.mapped_);
#ifdef _WIN32
    std::swap(file_, o.file_);
    std::swap(mapping_, o.mapping_);
#endif
}

#ifdef _WIN32

std::string SnapBuf::spillDirectory()
{
    static std::once_flag once;
    static std::string dir;
    std::call_once(once, [] {
        wchar_t buf[MAX_PATH + 2];
        DWORD n = 0;
        if (_wgetenv(L"CHEATMAGIC_TMPDIR")) n = GetFullPathNameW(_wgetenv(L"CHEATMAGIC_TMPDIR"), MAX_PATH, buf, nullptr);
        if (n == 0 || n > MAX_PATH) n = GetTempPathW(MAX_PATH, buf);
        if (n == 0 || n > MAX_PATH) return;
        int len = WideCharToMultiByte(CP_UTF8, 0, buf, static_cast<int>(n), nullptr, 0, nullptr, nullptr);
        dir.resize(static_cast<size_t>(len));
        WideCharToMultiByte(CP_UTF8, 0, buf, static_cast<int>(n), dir.data(), len, nullptr, nullptr);
    });
    return dir;
}

static bool mapTemp(size_t size, void** file, void** mapping, uint8_t** ptr)
{
    const std::string dir = SnapBuf::spillDirectory();
    if (dir.empty()) return false;
    int n = MultiByteToWideChar(CP_UTF8, 0, dir.c_str(), -1, nullptr, 0);
    std::wstring wdir(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, dir.c_str(), -1, wdir.data(), n);
    wchar_t name[MAX_PATH + 2];
    if (!GetTempFileNameW(wdir.c_str(), L"cms", 0, name)) return false;
    HANDLE f = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        DeleteFileW(name);
        return false;
    }
    const uint64_t sz = size;
    // Étend le fichier à la taille voulue : échoue proprement si le disque est plein.
    HANDLE m = CreateFileMappingW(f, nullptr, PAGE_READWRITE, static_cast<DWORD>(sz >> 32), static_cast<DWORD>(sz), nullptr);
    void* p = m ? MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, size) : nullptr;
    if (!p) {
        if (m) CloseHandle(m);
        CloseHandle(f);
        return false;
    }
    *file = f;
    *mapping = m;
    *ptr = static_cast<uint8_t*>(p);
    return true;
}

#else

std::string SnapBuf::spillDirectory()
{
    static std::once_flag once;
    static std::string dir;
    std::call_once(once, [] {
        std::string candidates[4];
        if (const char* e = std::getenv("CHEATMAGIC_TMPDIR"); e && *e) candidates[0] = e;
        if (const char* e = std::getenv("XDG_CACHE_HOME"); e && *e) candidates[1] = std::string(e) + "/dollydebug";
        if (const char* e = std::getenv("HOME"); e && *e) candidates[2] = std::string(e) + "/.cache/dollydebug";
        candidates[3] = "/var/tmp";
        for (auto& c : candidates) {
            if (c.empty()) continue;
            ::mkdir(c.c_str(), 0700); // un seul niveau : le parent (~/.cache) existe en pratique
            struct statfs fs;
            if (::statfs(c.c_str(), &fs) != 0) continue;
            if (static_cast<unsigned long>(fs.f_type) == 0x01021994ul) continue; // tmpfs : ce serait de la RAM
            if (::access(c.c_str(), W_OK | X_OK) != 0) continue;
            dir = c;
            return;
        }
    });
    return dir;
}

static uint8_t* mapTemp(size_t size)
{
    const std::string dir = SnapBuf::spillDirectory();
    if (dir.empty()) return nullptr;
    // Fichier anonyme : il disparaît tout seul, même si CheatMagic plante.
    int fd = ::open(dir.c_str(), O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) {
        std::string tmpl = dir + "/snapXXXXXX";
        fd = ::mkostemp(tmpl.data(), O_CLOEXEC);
        if (fd < 0) return nullptr;
        ::unlink(tmpl.c_str());
    }
    // Réserve réellement les blocs : sans cela, un disque plein provoquerait un SIGBUS à l'écriture.
    if (::posix_fallocate(fd, 0, static_cast<off_t>(size)) != 0) {
        ::close(fd);
        return nullptr;
    }
    void* p = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    ::close(fd); // le mappage garde le fichier en vie
    return p == MAP_FAILED ? nullptr : static_cast<uint8_t*>(p);
}

#endif

bool SnapBuf::allocate(size_t size, bool onDisk)
{
    release();
    if (size == 0) return true;
    if (onDisk) {
#ifdef _WIN32
        if (mapTemp(size, &file_, &mapping_, &ptr_)) mapped_ = true;
#else
        if ((ptr_ = mapTemp(size))) mapped_ = true;
#endif
    }
    if (!ptr_) {
        ptr_ = static_cast<uint8_t*>(std::malloc(size));
        if (!ptr_) return false;
    }
    size_ = cap_ = size;
    return true;
}

void SnapBuf::release()
{
    if (ptr_) {
        if (mapped_) {
#ifdef _WIN32
            UnmapViewOfFile(ptr_);
            CloseHandle(static_cast<HANDLE>(mapping_));
            CloseHandle(static_cast<HANDLE>(file_)); // FILE_FLAG_DELETE_ON_CLOSE supprime le fichier
            file_ = mapping_ = nullptr;
#else
            ::munmap(ptr_, cap_);
#endif
        } else {
            std::free(ptr_);
        }
    }
    ptr_ = nullptr;
    size_ = cap_ = 0;
    mapped_ = false;
}

} // namespace cm
