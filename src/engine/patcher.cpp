#include "patcher.hpp"

#include "i18n.hpp"
#include "payload.hpp"
#include "process.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace cm {

namespace {

constexpr uint32_t kVersion = 1;
constexpr size_t kBlock = 1 << 20;

bool fail(std::string* error, std::string text)
{
    if (error) *error = std::move(text);
    return false;
}

// Taille et CRC32 d'un fichier, lu par blocs.
bool fingerprint(const fs::path& path, uint64_t& size, uint32_t& crc)
{
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::vector<uint8_t> buf(kBlock);
    size = 0;
    crc = 0;
    while (f) {
        f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const auto n = static_cast<size_t>(f.gcount());
        crc = crc32(buf.data(), n, crc);
        size += n;
    }
    return f.eof();
}

// Première copie .bak libre, ou qui contient déjà l'original (même empreinte).
bool makeBackup(const PatcherConfig& cfg, const fs::path& target, std::string* backupPath, std::string* error)
{
    for (int i = 1; i < 100; ++i) {
        fs::path bak = target;
        bak += i == 1 ? std::string(".bak") : ".bak" + std::to_string(i);
        std::error_code ec;
        if (fs::exists(fs::symlink_status(bak, ec))) {
            uint64_t size = 0;
            uint32_t crc = 0;
            if (!fs::is_regular_file(bak, ec) || !fingerprint(bak, size, crc) || size != cfg.originalSize || crc != cfg.originalCrc)
                continue;
        } else if (!fs::copy_file(target, bak, ec)) {
            fs::remove(bak, ec);
            break;
        }
        if (backupPath) *backupPath = pathToUtf8(bak);
        return true;
    }
    return fail(error, T("Impossible de créer la sauvegarde : le dossier est-il protégé en écriture ?"));
}

bool writeChunks(const PatcherConfig& cfg, const fs::path& file, bool restore)
{
    {
        std::fstream f(file, std::ios::binary | std::ios::in | std::ios::out);
        if (!f) return false;
        for (const auto& c : cfg.chunks) {
            const auto& bytes = restore ? c.before : c.after;
            if (bytes.empty()) continue;
            f.seekp(static_cast<std::streamoff>(c.offset));
            f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        f.close();
        if (!f) return false;
    }
    std::error_code ec;
    fs::resize_file(file, restore ? cfg.originalSize : cfg.patchedSize, ec);
    return !ec;
}

} // namespace

uint32_t crc32(const uint8_t* data, size_t n, uint32_t crc)
{
    static const auto table = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = c & 1 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        return t;
    }();
    crc = ~crc;
    for (size_t i = 0; i < n; ++i) crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

bool diffForPatch(const PatchInput& original, const PatchInput& patched, PatcherConfig& cfg, std::string* error)
{
    cfg.chunks.clear();
    cfg.originalSize = original.size;
    cfg.patchedSize = patched.size;
    cfg.originalCrc = cfg.patchedCrc = 0;
    std::vector<uint8_t> x(kBlock), y(kBlock);
    uint64_t stored = 0;
    for (uint64_t at = 0; at < std::max(original.size, patched.size); at += kBlock) {
        const auto part = [at](uint64_t size) { return at < size ? static_cast<size_t>(std::min<uint64_t>(kBlock, size - at)) : size_t(0); };
        const size_t nx = part(original.size), ny = part(patched.size), common = std::min(nx, ny);
        if ((nx && original.read(at, x.data(), nx) != nx) || (ny && patched.read(at, y.data(), ny) != ny))
            return fail(error, T("Impossible de lire le fichier."));
        cfg.originalCrc = crc32(x.data(), nx, cfg.originalCrc);
        cfg.patchedCrc = crc32(y.data(), ny, cfg.patchedCrc);
        for (size_t i = 0; i < common;) {
            if (x[i] == y[i]) {
                ++i;
                continue;
            }
            size_t e = i + 1;
            while (e < common && x[e] != y[e]) ++e;
            // Une plage à cheval sur deux blocs reste une seule plage.
            if (cfg.chunks.empty() || cfg.chunks.back().offset + cfg.chunks.back().before.size() != at + i)
                cfg.chunks.push_back({at + i, {}, {}});
            auto& c = cfg.chunks.back();
            c.before.insert(c.before.end(), x.begin() + static_cast<std::ptrdiff_t>(i), x.begin() + static_cast<std::ptrdiff_t>(e));
            c.after.insert(c.after.end(), y.begin() + static_cast<std::ptrdiff_t>(i), y.begin() + static_cast<std::ptrdiff_t>(e));
            stored += 2 * (e - i);
            i = e;
        }
        // Fin du plus long des deux fichiers : une seule plage, à partir de la fin du plus court.
        if (nx != ny) {
            const uint64_t tail = std::min(original.size, patched.size);
            if (cfg.chunks.empty() || cfg.chunks.back().offset != tail) cfg.chunks.push_back({tail, {}, {}});
            auto& c = cfg.chunks.back();
            c.before.insert(c.before.end(), x.begin() + static_cast<std::ptrdiff_t>(common), x.begin() + static_cast<std::ptrdiff_t>(nx));
            c.after.insert(c.after.end(), y.begin() + static_cast<std::ptrdiff_t>(common), y.begin() + static_cast<std::ptrdiff_t>(ny));
            stored += (nx - common) + (ny - common);
        }
        if (stored > kMaxPatchBytes)
            return fail(error, T("Les deux fichiers sont trop différents pour en faire un patch (plus de 256 Mo à embarquer)."));
    }
    if (cfg.chunks.empty()) return fail(error, T("Les deux contenus sont identiques : il n'y a rien à modifier."));
    return true;
}

bool validTargetName(const std::string& name)
{
    return !name.empty() && name != "." && name != ".." && name.find_first_of(std::string("/\\:\0", 4)) == std::string::npos;
}

std::vector<uint8_t> serializePatcher(const PatcherConfig& cfg)
{
    PayloadWriter w;
    w.u32(kVersion);
    w.blob(serializeTrainer(cfg.look));
    w.str(cfg.targetName);
    w.u8(cfg.backup ? 1 : 0);
    w.u64(cfg.originalSize);
    w.u32(cfg.originalCrc);
    w.u64(cfg.patchedSize);
    w.u32(cfg.patchedCrc);
    w.u32(static_cast<uint32_t>(cfg.chunks.size()));
    for (const auto& c : cfg.chunks) {
        w.u64(c.offset);
        w.blob(c.before);
        w.blob(c.after);
    }
    return w.out;
}

std::optional<PatcherConfig> deserializePatcher(const std::vector<uint8_t>& data)
{
    PayloadReader r{data};
    if (r.u32() != kVersion) return std::nullopt;
    PatcherConfig cfg;
    auto look = deserializeTrainer(r.blob());
    if (!look) return std::nullopt;
    cfg.look = std::move(*look);
    cfg.targetName = r.str();
    cfg.backup = r.u8() != 0;
    cfg.originalSize = r.u64();
    cfg.originalCrc = r.u32();
    cfg.patchedSize = r.u64();
    cfg.patchedCrc = r.u32();
    const uint32_t n = r.u32();
    if (!r.ok || !validTargetName(cfg.targetName)) return std::nullopt;
    const uint64_t common = std::min(cfg.originalSize, cfg.patchedSize);
    uint64_t next = 0;
    for (uint32_t i = 0; i < n; ++i) {
        PatchChunk c;
        c.offset = r.u64();
        c.before = r.blob();
        c.after = r.blob();
        if (!r.ok || c.offset < next) return std::nullopt;
        // Dans la partie commune, ou exactement la fin ajoutée / coupée.
        const bool inside = c.offset < common && c.before.size() == c.after.size() && c.before.size() <= common - c.offset;
        const bool tail = c.offset == common && c.before.size() == cfg.originalSize - common && c.after.size() == cfg.patchedSize - common;
        if (!inside && !tail) return std::nullopt;
        next = c.offset + std::max(c.before.size(), c.after.size());
        cfg.chunks.push_back(std::move(c));
    }
    if (cfg.chunks.empty() || r.p != data.size()) return std::nullopt;
    return cfg;
}

bool buildPatcher(const std::string& stubPath, const std::string& outPath, const PatcherConfig& cfg, std::string* error)
{
    return writeWithPayload(stubPath, outPath, serializePatcher(cfg), kPatcherMagic, cfg.look.icons, error);
}

std::optional<PatcherConfig> loadEmbeddedPatcher(const std::string& exePath)
{
    const auto payload = readPayload(exePath, kPatcherMagic);
    return payload ? deserializePatcher(*payload) : std::nullopt;
}

PatchState patchState(const PatcherConfig& cfg, const std::string& path)
{
    const fs::path p = pathFromUtf8(path);
    std::error_code ec;
    if (!fs::is_regular_file(p, ec)) return PatchState::Missing;
    const uint64_t len = fs::file_size(p, ec);
    if (!ec && len != cfg.originalSize && len != cfg.patchedSize) return PatchState::Unknown;
    uint64_t size = 0;
    uint32_t crc = 0;
    if (!fingerprint(p, size, crc)) return PatchState::Unreadable;
    if (size == cfg.originalSize && crc == cfg.originalCrc) return PatchState::Original;
    if (size == cfg.patchedSize && crc == cfg.patchedCrc) return PatchState::Patched;
    return PatchState::Unknown;
}

bool applyPatch(const PatcherConfig& cfg, const std::string& path, bool restore, std::string* backupPath, std::string* error)
{
    if (backupPath) backupPath->clear();
    switch (patchState(cfg, path)) {
    case PatchState::Missing: return fail(error, T("Fichier introuvable."));
    case PatchState::Unreadable: return fail(error, T("Impossible de lire le fichier."));
    case PatchState::Unknown: return fail(error, T("Ce n'est pas la version attendue du fichier : rien n'a été modifié."));
    case PatchState::Original:
        if (restore) return fail(error, T("Le fichier est déjà celui d'origine."));
        break;
    case PatchState::Patched:
        if (!restore) return fail(error, T("Le patch est déjà appliqué."));
        break;
    }
    std::error_code ec;
    const fs::path target = fs::canonical(pathFromUtf8(path), ec); // un lien symbolique reste un lien
    if (ec) return fail(error, T("Fichier introuvable."));
    if (!restore && cfg.backup && !makeBackup(cfg, target, backupPath, error)) return false;

    fs::path tmp = target;
    tmp += ".dollydbg-tmp";
    const auto giveUp = [&](const char* why) {
        std::error_code ignored;
        fs::remove(tmp, ignored);
        return fail(error, why);
    };
    const char* denied = T("Impossible d'écrire dans le dossier du fichier : droits insuffisants ou disque plein.");
    fs::remove(tmp, ec); // reste d'une tentative interrompue
    if (!fs::copy_file(target, tmp, ec)) return giveUp(denied);
    // Fichier en lecture seule : la copie doit rester modifiable le temps de l'écriture.
    const fs::perms perms = fs::status(target, ec).permissions();
    fs::permissions(tmp, fs::perms::owner_write, fs::perm_options::add, ec);
    if (!writeChunks(cfg, tmp, restore)) return giveUp(denied);
    uint64_t size = 0;
    uint32_t crc = 0;
    if (!fingerprint(tmp, size, crc) || size != (restore ? cfg.originalSize : cfg.patchedSize) ||
        crc != (restore ? cfg.originalCrc : cfg.patchedCrc))
        return giveUp(T("Le résultat ne correspond pas à celui attendu : rien n'a été modifié."));
#ifndef _WIN32
    struct stat st{};
    if (::stat(target.c_str(), &st) == 0 && (st.st_uid != ::geteuid() || st.st_gid != ::getegid()))
        if (::chown(tmp.c_str(), st.st_uid, st.st_gid) != 0) {} // au mieux : lancé avec sudo
#endif
    fs::permissions(tmp, perms, ec);
    fs::rename(tmp, target, ec);
    if (ec) return giveUp(T("Impossible de remplacer le fichier : fermez le programme s'il est lancé, puis réessayez."));
    return true;
}

namespace {

uint64_t le(const std::vector<uint8_t>& b, size_t at, size_t n)
{
    uint64_t v = 0;
    if (at > b.size() || b.size() - at < n) return 0;
    for (size_t i = 0; i < n; ++i) v |= static_cast<uint64_t>(b[at + i]) << (8 * i);
    return v;
}

} // namespace

std::optional<uint64_t> imageFileOffset(const std::string& path, uint64_t rva)
{
    std::ifstream f(pathFromUtf8(path), std::ios::binary);
    if (!f) return std::nullopt;
    std::vector<uint8_t> h(0x10000);
    f.read(reinterpret_cast<char*>(h.data()), static_cast<std::streamsize>(h.size()));
    h.resize(static_cast<size_t>(f.gcount()));
    if (h.size() >= 0x40 && h[0] == 'M' && h[1] == 'Z') {
        const size_t pe = le(h, 0x3C, 4);
        if (le(h, pe, 4) != 0x4550) return std::nullopt;
        const size_t sections = le(h, pe + 6, 2), optSize = le(h, pe + 20, 2), opt = pe + 24;
        const uint64_t headers = le(h, opt + 60, 4);
        if (rva < headers) return rva;
        for (size_t i = 0; i < sections; ++i) {
            const size_t s = opt + optSize + i * 40;
            if (s + 40 > h.size()) return std::nullopt;
            const uint64_t va = le(h, s + 12, 4), raw = le(h, s + 16, 4), ptr = le(h, s + 20, 4) & ~0x1FFull;
            if (rva >= va && rva - va < raw) return ptr + (rva - va);
        }
        return std::nullopt;
    }
    if (h.size() >= 0x34 && h[0] == 0x7F && h[1] == 'E' && h[2] == 'L' && h[3] == 'F' && h[5] == 1) {
        const bool is64 = h[4] == 2;
        const size_t phoff = le(h, is64 ? 0x20 : 0x1C, is64 ? 8 : 4), phentsize = le(h, is64 ? 0x36 : 0x2A, 2),
                     phnum = le(h, is64 ? 0x38 : 0x2C, 2);
        struct Load {
            uint64_t offset, vaddr, filesz;
        };
        std::vector<Load> loads;
        for (size_t i = 0; i < phnum; ++i) {
            const size_t p = phoff + i * phentsize;
            if (p + (is64 ? 56 : 32) > h.size()) return std::nullopt;
            if (le(h, p, 4) != 1) continue; // PT_LOAD
            loads.push_back(is64 ? Load{le(h, p + 8, 8), le(h, p + 16, 8), le(h, p + 32, 8)}
                                 : Load{le(h, p + 4, 4), le(h, p + 8, 4), le(h, p + 16, 4)});
        }
        if (loads.empty()) return std::nullopt;
        uint64_t lo = UINT64_MAX;
        for (const auto& l : loads) lo = std::min(lo, l.vaddr);
        const uint64_t vaddr = (lo & ~0xFFFull) + rva;
        for (const auto& l : loads)
            if (vaddr >= l.vaddr && vaddr - l.vaddr < l.filesz) return l.offset + (vaddr - l.vaddr);
    }
    return std::nullopt;
}

// ---------------------------------------------------------------- loader

namespace {
constexpr uint32_t kLoaderVersion = 1;

bool sameName(const std::string& a, const std::string& b)
{
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
               return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
           });
}
} // namespace

std::vector<uint8_t> serializeLoader(const LoaderConfig& cfg)
{
    PayloadWriter w;
    w.u32(kLoaderVersion);
    w.blob(serializeTrainer(cfg.look));
    w.str(cfg.targetName);
    w.str(cfg.arguments);
    w.u32(static_cast<uint32_t>(cfg.patches.size()));
    for (const auto& p : cfg.patches) {
        w.str(p.module);
        w.u64(p.offset);
        w.blob(p.before);
        w.blob(p.after);
    }
    return w.out;
}

std::optional<LoaderConfig> deserializeLoader(const std::vector<uint8_t>& data)
{
    PayloadReader r{data};
    if (r.u32() != kLoaderVersion) return std::nullopt;
    LoaderConfig cfg;
    auto look = deserializeTrainer(r.blob());
    if (!look) return std::nullopt;
    cfg.look = std::move(*look);
    cfg.targetName = r.str();
    cfg.arguments = r.str();
    const uint32_t n = r.u32();
    if (!r.ok || !validTargetName(cfg.targetName)) return std::nullopt;
    for (uint32_t i = 0; i < n; ++i) {
        LoaderPatch p;
        p.module = r.str();
        p.offset = r.u64();
        p.before = r.blob();
        p.after = r.blob();
        if (!r.ok || !validTargetName(p.module) || p.before.empty() || p.before.size() != p.after.size()) return std::nullopt;
        cfg.patches.push_back(std::move(p));
    }
    if (cfg.patches.empty() || r.p != data.size()) return std::nullopt;
    return cfg;
}

bool buildLoader(const std::string& stubPath, const std::string& outPath, const LoaderConfig& cfg, std::string* error)
{
    return writeWithPayload(stubPath, outPath, serializeLoader(cfg), kLoaderMagic, cfg.look.icons, error);
}

std::optional<LoaderConfig> loadEmbeddedLoader(const std::string& exePath)
{
    const auto payload = readPayload(exePath, kLoaderMagic);
    return payload ? deserializeLoader(*payload) : std::nullopt;
}

std::vector<std::string> splitArguments(const std::string& arguments)
{
    std::vector<std::string> out;
    std::string cur;
    bool quoted = false, any = false;
    for (char c : arguments) {
        if (c == '"') {
            quoted = !quoted;
            any = true;
        } else if (!quoted && std::isspace(static_cast<unsigned char>(c))) {
            if (any) out.push_back(std::move(cur));
            cur.clear();
            any = false;
        } else {
            cur += c;
            any = true;
        }
    }
    if (any) out.push_back(std::move(cur));
    return out;
}

void applyLoaderPatches(Process& proc, const LoaderConfig& cfg, std::vector<LoaderPatchState>& state,
                        const std::vector<ModuleInfo>* modules)
{
    state.resize(cfg.patches.size(), LoaderPatchState::Waiting);
    if (!proc.isOpen()) return;
    std::vector<ModuleInfo> mods;
    bool listed = modules != nullptr;
    if (modules) mods = *modules;
    for (size_t i = 0; i < cfg.patches.size(); ++i) {
        if (state[i] == LoaderPatchState::Applied || state[i] == LoaderPatchState::Failed) continue;
        const auto& p = cfg.patches[i];
        if (!listed) {
            mods = proc.modules(true);
            listed = true;
        }
        const auto m = std::find_if(mods.begin(), mods.end(), [&](const ModuleInfo& x) { return sameName(x.name, p.module); });
        if (m == mods.end() || p.offset + p.before.size() > m->size) continue; // pas encore chargé
        std::vector<uint8_t> cur(p.before.size());
        if (!proc.readExact(m->base + p.offset, cur.data(), cur.size())) continue;
        if (cur == p.after) state[i] = LoaderPatchState::Applied;
        else if (cur != p.before) state[i] = LoaderPatchState::Different;
        else if (proc.write(m->base + p.offset, p.after) && proc.readExact(m->base + p.offset, cur.data(), cur.size()) && cur == p.after)
            state[i] = LoaderPatchState::Applied;
        else state[i] = LoaderPatchState::Failed;
    }
}

} // namespace cm
