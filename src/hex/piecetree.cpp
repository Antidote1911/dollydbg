#include "piecetree.hpp"

#include <algorithm>
#include <cstring>
#include <random>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace hex {

size_t MemoryStore::read(uint64_t offset, uint8_t* out, size_t n) const
{
    if (offset >= data_.size()) return 0;
    const size_t got = static_cast<size_t>(std::min<uint64_t>(n, data_.size() - offset));
    std::memcpy(out, data_.data() + offset, got);
    return got;
}

// ====================================================================== disque

#ifdef _WIN32

namespace {

// Au plus 1 Gio par appel (le compteur de Windows tient sur 32 bits).
constexpr size_t kMaxIo = size_t(1) << 30;

OVERLAPPED at(uint64_t offset)
{
    OVERLAPPED o{};
    o.Offset = static_cast<DWORD>(offset);
    o.OffsetHigh = static_cast<DWORD>(offset >> 32);
    return o;
}

size_t readAt(HANDLE h, uint64_t offset, uint8_t* out, size_t n)
{
    size_t got = 0;
    while (got < n) {
        OVERLAPPED o = at(offset + got);
        DWORD r = 0;
        if (!ReadFile(h, out + got, static_cast<DWORD>(std::min(n - got, kMaxIo)), &r, &o) || !r) break;
        got += r;
    }
    return got;
}

bool writeAt(HANDLE h, uint64_t offset, const uint8_t* data, size_t n)
{
    size_t done = 0;
    while (done < n) {
        OVERLAPPED o = at(offset + done);
        DWORD w = 0;
        if (!WriteFile(h, data + done, static_cast<DWORD>(std::min(n - done, kMaxIo)), &w, &o) || !w) return false;
        done += w;
    }
    return true;
}

} // namespace

std::shared_ptr<DiskStore> DiskStore::open(const std::filesystem::path& path)
{
    // FILE_SHARE_DELETE : le fichier peut être renommé puis remplacé pendant qu'il est ouvert.
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return nullptr;
    LARGE_INTEGER size;
    if (!GetFileSizeEx(h, &size)) {
        CloseHandle(h);
        return nullptr;
    }
    auto s = std::shared_ptr<DiskStore>(new DiskStore);
    s->handle_ = h;
    s->size_ = static_cast<uint64_t>(size.QuadPart);
    return s;
}

DiskStore::~DiskStore()
{
    if (handle_) CloseHandle(handle_);
}

size_t DiskStore::read(uint64_t offset, uint8_t* out, size_t n) const { return readAt(handle_, offset, out, n); }

bool DiskStore::isStill(const std::filesystem::path& path) const
{
    const auto other = open(path);
    BY_HANDLE_FILE_INFORMATION a{}, b{};
    return other && other->size_ == size_ && GetFileInformationByHandle(handle_, &a) && GetFileInformationByHandle(other->handle_, &b) &&
           a.dwVolumeSerialNumber == b.dwVolumeSerialNumber && a.nFileIndexHigh == b.nFileIndexHigh && a.nFileIndexLow == b.nFileIndexLow;
}

#else

namespace {

size_t readAt(int fd, uint64_t offset, uint8_t* out, size_t n)
{
    size_t got = 0;
    while (got < n) {
        const ssize_t r = ::pread(fd, out + got, n - got, static_cast<off_t>(offset + got));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += static_cast<size_t>(r);
    }
    return got;
}

bool writeAt(int fd, uint64_t offset, const uint8_t* data, size_t n)
{
    size_t done = 0;
    while (done < n) {
        const ssize_t w = ::pwrite(fd, data + done, n - done, static_cast<off_t>(offset + done));
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        done += static_cast<size_t>(w);
    }
    return true;
}

} // namespace

std::shared_ptr<DiskStore> DiskStore::open(const std::filesystem::path& path)
{
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return nullptr;
    struct stat st {};
    // lseek plutôt que st_size : un périphérique (/dev/sda) annonce 0 par fstat.
    const off_t end = ::fstat(fd, &st) == 0 && !S_ISDIR(st.st_mode) ? ::lseek(fd, 0, SEEK_END) : -1;
    if (end < 0) {
        ::close(fd);
        return nullptr;
    }
    auto s = std::shared_ptr<DiskStore>(new DiskStore);
    s->fd_ = fd;
    s->size_ = static_cast<uint64_t>(end);
    return s;
}

DiskStore::~DiskStore()
{
    if (fd_ >= 0) ::close(fd_);
}

size_t DiskStore::read(uint64_t offset, uint8_t* out, size_t n) const { return readAt(fd_, offset, out, n); }

bool DiskStore::isStill(const std::filesystem::path& path) const
{
    struct stat a {}, b {};
    return ::fstat(fd_, &a) == 0 && ::stat(path.c_str(), &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino &&
           S_ISREG(b.st_mode) && static_cast<uint64_t>(b.st_size) == size_;
}

#endif

PatchResult patchFile(const std::filesystem::path& path, const std::vector<Patch>& patches)
{
#ifdef _WIN32
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return PatchResult::Refused;
    auto close = [&] { return CloseHandle(f) != 0; };
#else
    const int f = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (f < 0) return PatchResult::Refused; // droits, programme en cours d'exécution…
    auto close = [&] { return ::close(f) == 0; };
#endif
    // Les octets remplacés sont lus d'abord : une écriture qui échoue en route est défaite.
    std::vector<std::vector<uint8_t>> before;
    before.reserve(patches.size());
    for (const auto& p : patches) {
        before.emplace_back(p.bytes.size());
        if (readAt(f, p.offset, before.back().data(), before.back().size()) != p.bytes.size()) {
            close();
            return PatchResult::Refused;
        }
    }
    for (size_t i = 0; i < patches.size(); ++i) {
        if (writeAt(f, patches[i].offset, patches[i].bytes.data(), patches[i].bytes.size())) continue;
        bool restored = true;
        for (size_t k = 0; k <= i; ++k) restored = writeAt(f, patches[k].offset, before[k].data(), before[k].size()) && restored;
        close();
        return restored ? PatchResult::Refused : PatchResult::Failed;
    }
    return close() ? PatchResult::Done : PatchResult::Failed;
}

// ====================================================================== arbre

namespace pieces {
namespace {

uint32_t nextPriority()
{
    thread_local std::minstd_rand rng{std::random_device{}()};
    return static_cast<uint32_t>(rng());
}

PieceTree with(const PieceNode& n, PieceTree left, PieceTree right)
{
    auto r = std::make_shared<PieceNode>();
    r->store = n.store;
    r->offset = n.offset;
    r->length = n.length;
    r->priority = n.priority;
    r->total = length(left) + n.length + length(right);
    r->left = std::move(left);
    r->right = std::move(right);
    return r;
}

struct Reader {
    uint64_t at, end; // plage demandée
    uint8_t* out;
    std::vector<bool>* ok;
    uint64_t readable; // fin de la partie lue sans trou
    bool broken = false;

    void run(const PieceTree& t, uint64_t base)
    {
        if (!t || base >= end || base + t->total <= at) return;
        run(t->left, base);
        const uint64_t begin = base + length(t->left);
        const uint64_t b = std::max(begin, at), e = std::min(begin + t->length, end);
        if (b < e) {
            const size_t n = static_cast<size_t>(e - b), where = static_cast<size_t>(b - at);
            const size_t got = t->store->read(t->offset + (b - begin), out + where, n);
            if (got < n) std::memset(out + where + got, 0, n - got);
            if (ok) {
                const auto first = ok->begin() + static_cast<std::ptrdiff_t>(where);
                std::fill(first, first + static_cast<std::ptrdiff_t>(got), true);
            }
            if (!broken) readable = b + got;
            broken = broken || got < n;
        }
        run(t->right, begin + t->length);
    }
};

} // namespace

PieceTree make(std::shared_ptr<const ByteStore> store, uint64_t offset, uint64_t len)
{
    if (!len) return nullptr;
    auto r = std::make_shared<PieceNode>();
    r->store = std::move(store);
    r->offset = offset;
    r->length = r->total = len;
    r->priority = nextPriority();
    return r;
}

PieceTree join(const PieceTree& a, const PieceTree& b)
{
    if (!a) return b;
    if (!b) return a;
    if (a->priority >= b->priority) return with(*a, a->left, join(a->right, b));
    return with(*b, join(a, b->left), b->right);
}

std::pair<PieceTree, PieceTree> split(const PieceTree& t, uint64_t at)
{
    if (!t || !at) return {nullptr, t};
    if (at >= t->total) return {t, nullptr};
    const uint64_t begin = length(t->left), end = begin + t->length;
    if (at <= begin) {
        auto [a, b] = split(t->left, at);
        return {a, with(*t, b, t->right)};
    }
    if (at >= end) {
        auto [a, b] = split(t->right, at - end);
        return {with(*t, t->left, a), b};
    }
    // Les deux moitiés reçoivent une nouvelle priorité : gardée, l'arbre dégénérerait en liste.
    const uint64_t head = at - begin;
    return {join(t->left, make(t->store, t->offset, head)), join(make(t->store, t->offset + head, t->length - head), t->right)};
}

PieceTree slice(const PieceTree& t, uint64_t at, uint64_t n) { return split(split(t, at).second, n).first; }

size_t read(const PieceTree& t, uint64_t at, uint8_t* out, size_t n, std::vector<bool>* ok)
{
    if (ok) ok->assign(n, false);
    const uint64_t size = length(t);
    const size_t inside = at < size ? static_cast<size_t>(std::min<uint64_t>(n, size - at)) : 0;
    if (inside < n) std::memset(out + inside, 0, n - inside);
    if (!inside) return 0;
    Reader r{at, at + inside, out, ok, at};
    r.run(t, 0);
    return static_cast<size_t>(r.readable - at);
}

bool each(const PieceTree& t, const std::function<bool(uint64_t, const PieceNode&)>& visit, uint64_t base)
{
    if (!t) return true;
    const uint64_t begin = base + length(t->left);
    return each(t->left, visit, base) && visit(begin, *t) && each(t->right, visit, begin + t->length);
}

} // namespace pieces
} // namespace hex
