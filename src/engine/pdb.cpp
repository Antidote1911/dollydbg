#include "pdb.hpp"

#include "process.hpp"

#include "PDB.h"
#include "PDB_DBIStream.h"
#include "PDB_InfoStream.h"
#include "PDB_RawFile.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <unordered_set>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace cm {

namespace {

// Fichier projeté en mémoire (lecture seule).
class MappedFile {
public:
    explicit MappedFile(const std::string& path)
    {
#ifdef _WIN32
        file_ = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file_ == INVALID_HANDLE_VALUE) return;
        LARGE_INTEGER sz;
        if (!GetFileSizeEx(file_, &sz) || sz.QuadPart == 0) return;
        map_ = CreateFileMappingA(file_, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!map_) return;
        data_ = MapViewOfFile(map_, FILE_MAP_READ, 0, 0, 0);
        size_ = data_ ? static_cast<size_t>(sz.QuadPart) : 0;
#else
        fd_ = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd_ < 0) return;
        struct stat st {};
        if (fstat(fd_, &st) != 0 || st.st_size <= 0 || !S_ISREG(st.st_mode)) return;
        void* p = mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ, MAP_PRIVATE, fd_, 0);
        if (p == MAP_FAILED) return;
        data_ = p;
        size_ = static_cast<size_t>(st.st_size);
#endif
    }
    ~MappedFile()
    {
#ifdef _WIN32
        if (data_) UnmapViewOfFile(data_);
        if (map_) CloseHandle(map_);
        if (file_ != INVALID_HANDLE_VALUE) CloseHandle(file_);
#else
        if (data_) munmap(data_, size_);
        if (fd_ >= 0) ::close(fd_);
#endif
    }
    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;
    const void* data() const { return data_; }
    size_t size() const { return size_; }

private:
#ifdef _WIN32
    HANDLE file_ = INVALID_HANDLE_VALUE;
    HANDLE map_ = nullptr;
#else
    int fd_ = -1;
#endif
    void* data_ = nullptr;
    size_t size_ = 0;
};

bool isError(PDB::ErrorCode e) { return e != PDB::ErrorCode::Success; }

uint64_t le(const uint8_t* p, int n)
{
    uint64_t v = 0;
    for (int i = n; i-- > 0;) v = (v << 8) | p[i];
    return v;
}

bool fileExists(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    return static_cast<bool>(f);
}

std::string baseName(std::string p)
{
    const size_t s = p.find_last_of("/\\");
    return s == std::string::npos ? p : p.substr(s + 1);
}

std::string dirName(const std::string& p)
{
    const size_t s = p.find_last_of("/\\");
    return s == std::string::npos ? std::string(".") : p.substr(0, s);
}

std::string lower(std::string s)
{
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

#ifndef _WIN32
// Variable d'environnement du processus débogué (WINEPREFIX…).
std::string processEnv(const Process& proc, const char* name)
{
    std::ifstream f("/proc/" + std::to_string(proc.pid()) + "/environ", std::ios::binary);
    const std::string want = std::string(name) + "=";
    for (std::string entry; std::getline(f, entry, '\0');)
        if (entry.rfind(want, 0) == 0) return entry.substr(want.size());
    return {};
}

// Chemin Windows vu par Wine → chemin Linux : lecteur résolu par <préfixe>/dosdevices/<x:>.
std::string wineToUnix(const Process& proc, const std::string& win)
{
    if (win.size() < 3 || win[1] != ':' || (win[2] != '\\' && win[2] != '/')) return {};
    std::string prefix = processEnv(proc, "WINEPREFIX");
    if (prefix.empty())
        if (const char* home = std::getenv("HOME")) prefix = std::string(home) + "/.wine";
    std::string rest = win.substr(3);
    std::replace(rest.begin(), rest.end(), '\\', '/');
    const char drive = static_cast<char>(std::tolower(static_cast<unsigned char>(win[0])));
    if (drive == 'z') return "/" + rest; // Z: est la racine dans la configuration par défaut
    return prefix + "/dosdevices/" + std::string(1, drive) + ":/" + rest;
}
#endif

std::mutex g_mtx;
std::vector<std::string> g_searchPath;
// Cache : GUID+âge → PDB lu (nul : cherché sans succès).
std::map<std::string, std::shared_ptr<const PdbData>> g_cache;

// Dossiers de _NT_SYMBOL_PATH : « dossier », « srv*cache*url », « cache*dossier ».
std::vector<std::string> ntSymbolDirs()
{
    std::vector<std::string> out;
    const char* env = std::getenv("_NT_SYMBOL_PATH");
    if (!env) return out;
    std::string all(env);
    size_t start = 0;
    while (start <= all.size()) {
        size_t end = all.find(';', start);
        if (end == std::string::npos) end = all.size();
        std::string part = all.substr(start, end - start);
        start = end + 1;
        if (part.empty()) continue;
        const size_t star = part.find('*');
        if (star == std::string::npos) {
            out.push_back(part);
            continue;
        }
        // srv*C:\cache*https://… ou cache*C:\cache : les parties locales seulement.
        size_t p = 0;
        while (p <= part.size()) {
            size_t q = part.find('*', p);
            if (q == std::string::npos) q = part.size();
            std::string piece = part.substr(p, q - p);
            p = q + 1;
            const std::string l = lower(piece);
            if (piece.empty() || l == "srv" || l == "cache" || l == "symsrv" || l.rfind("http", 0) == 0 || l.find(".dll") != std::string::npos)
                continue;
            out.push_back(piece);
        }
    }
    return out;
}

} // namespace

std::string CodeViewInfo::guidText() const
{
    // Data1 (4 octets), Data2, Data3 en petit-boutiste, puis Data4 tel quel.
    static const char* hex = "0123456789ABCDEF";
    std::string s;
    auto put = [&](uint8_t b) {
        s += hex[b >> 4];
        s += hex[b & 15];
    };
    for (int i : {3, 2, 1, 0, 5, 4, 7, 6}) put(guid[size_t(i)]);
    for (int i = 8; i < 16; ++i) put(guid[size_t(i)]);
    return s;
}

std::optional<CodeViewInfo> readCodeView(const Process& proc, uint64_t base)
{
    auto u = [&](uint64_t a, int n) -> std::optional<uint64_t> {
        uint8_t b[8] = {};
        if (!proc.readExact(a, b, static_cast<size_t>(n))) return std::nullopt;
        return le(b, n);
    };
    auto mz = u(base, 2);
    if (!mz || *mz != 0x5A4D) return std::nullopt;
    auto lfanew = u(base + 0x3C, 4);
    if (!lfanew) return std::nullopt;
    const uint64_t nt = base + *lfanew;
    auto sig = u(nt, 4);
    if (!sig || *sig != 0x4550) return std::nullopt;
    const uint64_t opt = nt + 24;
    auto magic = u(opt, 2);
    if (!magic) return std::nullopt;
    const bool pe64 = *magic == 0x20B;
    const uint64_t dirs = opt + (pe64 ? 112 : 96);
    auto dbgRva = u(dirs + 6 * 8, 4), dbgSize = u(dirs + 6 * 8 + 4, 4);
    if (!dbgRva || !dbgSize || !*dbgRva) return std::nullopt;
    // IMAGE_DEBUG_DIRECTORY (28 octets) : Type à +12, AddressOfRawData à +20.
    for (uint64_t e = 0; e + 28 <= std::min<uint64_t>(*dbgSize, 28 * 32); e += 28) {
        const uint64_t d = base + *dbgRva + e;
        auto type = u(d + 12, 4), rva = u(d + 20, 4), size = u(d + 16, 4);
        if (!type || *type != 2 || !rva || !*rva || !size || *size < 24) continue; // 2 : CODEVIEW
        uint8_t buf[24 + 260] = {};
        const size_t n = std::min<uint64_t>(*size, sizeof buf);
        if (proc.read(base + *rva, buf, n) < 24 || std::memcmp(buf, "RSDS", 4) != 0) continue;
        CodeViewInfo cv;
        std::memcpy(cv.guid.data(), buf + 4, 16);
        cv.age = static_cast<uint32_t>(le(buf + 20, 4));
        cv.path.assign(reinterpret_cast<const char*>(buf + 24), strnlen(reinterpret_cast<const char*>(buf + 24), n - 24));
        return cv;
    }
    return std::nullopt;
}

std::shared_ptr<const PdbData> loadPdb(const std::string& path, const CodeViewInfo* expected, std::string* error)
{
    auto fail = [&](const char* msg) -> std::shared_ptr<const PdbData> {
        if (error) *error = msg;
        return nullptr;
    };
    MappedFile file(path);
    if (!file.data()) return fail("fichier illisible");
    if (isError(PDB::ValidateFile(file.data(), file.size()))) return fail("ce n'est pas un fichier PDB");
    const PDB::RawFile raw = PDB::CreateRawFile(file.data());
    if (isError(PDB::HasValidDBIStream(raw))) return fail("flux DBI absent");
    const PDB::InfoStream info(raw);
    if (expected && std::memcmp(&info.GetHeader()->guid, expected->guid.data(), 16) != 0)
        return fail("identifiant différent de celui du module");
    const PDB::DBIStream dbi = PDB::CreateDBIStream(raw);
    if (isError(dbi.HasValidImageSectionStream(raw))) return fail("table des sections absente");

    auto out = std::make_shared<PdbData>();
    out->path = path;
    const PDB::ImageSectionStream sections = dbi.CreateImageSectionStream(raw);
    const PDB::ModuleInfoStream modules = dbi.CreateModuleInfoStream(raw);
    std::unordered_set<uint32_t> seen;

    // Fonctions des modules (avec leur taille).
    using Kind = PDB::CodeView::DBI::SymbolRecordKind;
    for (const auto& mod : modules.GetModules()) {
        if (!mod.HasSymbolStream()) continue;
        const PDB::ModuleSymbolStream stream = mod.CreateSymbolStream(raw);
        stream.ForEachSymbol([&](const PDB::CodeView::DBI::Record* r) {
            const char* name = nullptr;
            uint32_t rva = 0, size = 0;
            switch (r->header.kind) {
            case Kind::S_LPROC32:
            case Kind::S_GPROC32:
                name = r->data.S_GPROC32.name;
                rva = sections.ConvertSectionOffsetToRVA(r->data.S_GPROC32.section, r->data.S_GPROC32.offset);
                size = r->data.S_GPROC32.codeSize;
                break;
            case Kind::S_LPROC32_ID:
            case Kind::S_GPROC32_ID:
                name = r->data.S_GPROC32_ID.name;
                rva = sections.ConvertSectionOffsetToRVA(r->data.S_GPROC32_ID.section, r->data.S_GPROC32_ID.offset);
                size = r->data.S_GPROC32_ID.codeSize;
                break;
            default: return;
            }
            if (!rva || !name || !seen.insert(rva).second) return;
            out->functions.push_back({rva, size, name});
        });
    }
    // Symboles publics : fonctions absentes des modules (bibliothèques sans informations détaillées).
    if (!isError(dbi.HasValidSymbolRecordStream(raw)) && !isError(dbi.HasValidPublicSymbolStream(raw))) {
        const PDB::CoalescedMSFStream records = dbi.CreateSymbolRecordStream(raw);
        const PDB::PublicSymbolStream publics = dbi.CreatePublicSymbolStream(raw);
        for (const PDB::HashRecord& h : publics.GetRecords()) {
            const PDB::CodeView::DBI::Record* r = publics.GetRecord(records, h);
            if (!r || r->header.kind != Kind::S_PUB32) continue;
            if ((PDB_AS_UNDERLYING(r->data.S_PUB32.flags) & PDB_AS_UNDERLYING(PDB::CodeView::DBI::PublicSymbolFlags::Function)) == 0u)
                continue;
            const uint32_t rva = sections.ConvertSectionOffsetToRVA(r->data.S_PUB32.section, r->data.S_PUB32.offset);
            if (!rva || !seen.insert(rva).second) continue;
            out->functions.push_back({rva, 0, r->data.S_PUB32.name});
        }
    }
    std::sort(out->functions.begin(), out->functions.end(),
              [](const PdbData::Function& a, const PdbData::Function& b) { return a.rva < b.rva; });

    // Lignes : blocs S_LINES de chaque module ; noms de fichiers par la table des sommes de contrôle du module
    // et le flux /names.
    if (info.HasNamesStream()) {
        const PDB::NamesStream names = info.CreateNamesStream(raw);
        std::map<std::string, uint32_t> fileIds;
        for (const auto& mod : modules.GetModules()) {
            if (!mod.HasLineStream()) continue;
            const PDB::ModuleLineStream stream = mod.CreateLineStream(raw);
            struct Pending {
                uint32_t rva, checksumOffset, line;
            };
            std::vector<Pending> pending;
            const PDB::CodeView::DBI::FileChecksumHeader* checksums = nullptr;
            stream.ForEachSection([&](const PDB::CodeView::DBI::LineSection* s) {
                using SubKind = PDB::CodeView::DBI::DebugSubsectionKind;
                if (s->header.kind == SubKind::S_FILECHECKSUMS) {
                    checksums = &s->checksumHeader;
                    return;
                }
                if (s->header.kind != SubKind::S_LINES) return;
                const uint32_t start = sections.ConvertSectionOffsetToRVA(s->linesHeader.sectionIndex, s->linesHeader.sectionOffset);
                if (!start) return;
                const uint32_t codeSize = s->linesHeader.codeSize;
                stream.ForEachLinesBlock(s, [&](const PDB::CodeView::DBI::LinesFileBlockHeader* b, const PDB::CodeView::DBI::Line* lines,
                                                const PDB::CodeView::DBI::Column*) {
                    for (uint32_t i = 0; i < b->numLines; ++i) {
                        const uint32_t ln = lines[i].linenumStart;
                        // 0xFEEFEE / 0xF00F00 : code sans ligne (généré par le compilateur).
                        if (ln == 0xFEEFEE || ln == 0xF00F00) continue;
                        pending.push_back({start + lines[i].offset, b->fileChecksumOffset, ln});
                    }
                    pending.push_back({start + codeSize, 0, 0}); // fin du bloc
                });
            });
            if (!checksums) continue;
            for (const Pending& p : pending) {
                uint32_t id = 0;
                if (p.line) {
                    const auto* h = reinterpret_cast<const PDB::CodeView::DBI::FileChecksumHeader*>(
                        reinterpret_cast<const uint8_t*>(checksums) + p.checksumOffset);
                    const char* f = names.GetFilename(h->filenameOffset);
                    auto [it, added] = fileIds.emplace(f ? f : "?", static_cast<uint32_t>(out->files.size()));
                    if (added) out->files.push_back(it->first);
                    id = it->second;
                }
                out->lines.push_back({p.rva, id, p.line});
            }
        }
        // À adresse égale, une vraie ligne l'emporte sur une fin de bloc (blocs contigus).
        std::stable_sort(out->lines.begin(), out->lines.end(), [](const PdbData::Line& a, const PdbData::Line& b) {
            return a.rva != b.rva ? a.rva < b.rva : (a.line == 0) > (b.line == 0);
        });
    }
    return out;
}

std::string hostPath(const Process& proc, const std::string& windowsPath)
{
#ifdef _WIN32
    (void)proc;
    return windowsPath;
#else
    return wineToUnix(proc, windowsPath);
#endif
}

std::vector<std::string> pdbCandidates(const Process& proc, const CodeViewInfo& cv, const std::string& modulePath)
{
    std::vector<std::string> out;
    auto add = [&](const std::string& p) {
        if (!p.empty() && std::find(out.begin(), out.end(), p) == out.end()) out.push_back(p);
    };
    const std::string pdbName = baseName(cv.path);
    add(cv.path);
#ifndef _WIN32
    add(wineToUnix(proc, cv.path));
#else
    (void)proc;
#endif
    const std::string dir = dirName(modulePath);
    const char sep = modulePath.find('\\') != std::string::npos ? '\\' : '/';
    if (!pdbName.empty()) add(dir + sep + pdbName);
    std::string stem = baseName(modulePath);
    if (const size_t dot = stem.rfind('.'); dot != std::string::npos) stem.resize(dot);
    add(dir + sep + stem + ".pdb");
    std::vector<std::string> dirs = pdbSearchPath();
    for (auto& d : ntSymbolDirs()) dirs.push_back(d);
    std::string ageHex;
    {
        char buf[16];
        std::snprintf(buf, sizeof buf, "%X", cv.age);
        ageHex = buf;
    }
    for (const std::string& d : dirs) {
        if (pdbName.empty()) break;
        add(d + "/" + pdbName);
        add(d + "/" + pdbName + "/" + cv.guidText() + ageHex + "/" + pdbName); // symstore
    }
    return out;
}

std::shared_ptr<const PdbData> pdbForModule(const Process& proc, uint64_t base, const std::string& modulePath)
{
    auto cv = readCodeView(proc, base);
    if (!cv) return nullptr;
    const std::string key = cv->guidText() + std::to_string(cv->age);
    {
        std::lock_guard lock(g_mtx);
        if (auto it = g_cache.find(key); it != g_cache.end()) return it->second;
    }
    std::shared_ptr<const PdbData> found;
    for (const std::string& p : pdbCandidates(proc, *cv, modulePath))
        if (fileExists(p) && (found = loadPdb(p, &*cv))) break;
    std::lock_guard lock(g_mtx);
    g_cache[key] = found;
    return found;
}

void setPdbSearchPath(std::vector<std::string> dirs)
{
    std::lock_guard lock(g_mtx);
    g_searchPath = std::move(dirs);
    for (auto it = g_cache.begin(); it != g_cache.end();)
        it = it->second ? std::next(it) : g_cache.erase(it);
}

std::vector<std::string> pdbSearchPath()
{
    std::lock_guard lock(g_mtx);
    return g_searchPath;
}

} // namespace cm
