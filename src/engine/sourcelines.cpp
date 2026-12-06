#include "sourcelines.hpp"

#include "pdb.hpp"

#include <algorithm>
#include <fstream>

#ifdef DD_HAVE_LIBDW
#include <elfutils/libdw.h>
#include <elfutils/libdwelf.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <unistd.h>
#endif

namespace cm {

struct SourceLines::ModuleLines {
    // Adresses relatives au module (déjà corrigées de l'adresse de chargement), triées.
    struct Row {
        uint64_t offset;
        uint32_t file;
        uint32_t line;
        bool stmt;
    };
    std::vector<Row> rows;
    std::vector<std::string> files;
    uint64_t base = 0;
    uint64_t size = 0;
};

namespace {

#ifdef DD_HAVE_LIBDW
// Adresse de chargement la plus basse (premier PT_LOAD) : la base du module dans le processus lui correspond.
std::optional<uint64_t> lowestLoad(Elf* elf)
{
    size_t n = 0;
    if (elf_getphdrnum(elf, &n) != 0) return std::nullopt;
    std::optional<uint64_t> lo;
    for (size_t i = 0; i < n; ++i) {
        GElf_Phdr ph;
        if (gelf_getphdr(elf, int(i), &ph) && ph.p_type == PT_LOAD) {
            const uint64_t a = ph.p_vaddr & ~uint64_t(0xFFF);
            if (!lo || a < *lo) lo = a;
        }
    }
    return lo;
}

std::string hexByte(unsigned v)
{
    static const char* d = "0123456789abcdef";
    return {d[v >> 4], d[v & 15]};
}

// Lit la table des lignes d'un fichier ELF (ou de son fichier de débogage séparé).
bool loadLines(const std::string& path, SourceLines::ModuleLines& out, int depth = 0)
{
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    elf_version(EV_CURRENT);
    Elf* elf = elf_begin(fd, ELF_C_READ_MMAP, nullptr);
    if (!elf) {
        ::close(fd);
        return false;
    }
    const auto low = lowestLoad(elf);
    bool ok = false;
    Dwarf* dw = dwarf_begin_elf(elf, DWARF_C_READ, nullptr);
    if (dw && low) {
        std::map<std::string, uint32_t> fileIds;
        Dwarf_Off off = 0, next = 0;
        size_t hsize = 0;
        while (dwarf_nextcu(dw, off, &next, &hsize, nullptr, nullptr, nullptr) == 0) {
            Dwarf_Die cu;
            if (dwarf_offdie(dw, off + hsize, &cu)) {
                Dwarf_Lines* lines = nullptr;
                size_t count = 0;
                if (dwarf_getsrclines(&cu, &lines, &count) == 0)
                    for (size_t i = 0; i < count; ++i) {
                        Dwarf_Line* l = dwarf_onesrcline(lines, i);
                        Dwarf_Addr a = 0;
                        int ln = 0;
                        bool stmt = false, end = false;
                        if (!l || dwarf_lineaddr(l, &a) != 0 || dwarf_lineno(l, &ln) != 0) continue;
                        dwarf_lineendsequence(l, &end);
                        dwarf_linebeginstatement(l, &stmt);
                        const char* f = dwarf_linesrc(l, nullptr, nullptr);
                        if (!f || a < *low) continue;
                        auto [it, added] = fileIds.emplace(f, uint32_t(out.files.size()));
                        if (added) out.files.push_back(f);
                        // Fin de séquence : ligne 0 (aucune ligne au-delà jusqu'à la séquence suivante).
                        out.rows.push_back({a - *low, it->second, end ? 0u : uint32_t(ln), stmt && !end});
                    }
            }
            off = next;
        }
        ok = !out.rows.empty();
    }
    // Pas de lignes : fichier de débogage séparé, par identifiant de build.
    if (!ok && depth == 0) {
        const void* id = nullptr;
        const ssize_t len = dwelf_elf_gnu_build_id(elf, &id);
        if (len > 1) {
            auto* b = static_cast<const unsigned char*>(id);
            std::string name = "/usr/lib/debug/.build-id/" + hexByte(b[0]) + "/";
            for (ssize_t i = 1; i < len; ++i) name += hexByte(b[i]);
            name += ".debug";
            ok = loadLines(name, out, 1);
        }
    }
    if (dw) dwarf_end(dw);
    elf_end(elf);
    ::close(fd);
    return ok;
}
#endif

} // namespace

SourceLines::SourceLines(const Process& proc) : proc_(proc) {}
SourceLines::~SourceLines() = default;

bool SourceLines::available()
{
#ifdef DD_HAVE_LIBDW
    return true;
#else
    return false;
#endif
}

void SourceLines::clear()
{
    std::lock_guard lock(mtx_);
    modules_.clear();
    files_.clear();
}

SourceLines::ModuleLines* SourceLines::moduleFor(uint64_t address)
{
    auto mod = proc_.moduleAt(address);
    if (!mod || mod->path.empty()) return nullptr;
    const std::string key = mod->path + "@" + std::to_string(mod->base);
    auto it = modules_.find(key);
    if (it == modules_.end()) {
        auto m = std::make_unique<ModuleLines>();
        m->base = mod->base;
        m->size = mod->size;
        uint8_t magic[2] = {};
        proc_.read(mod->base, magic, 2);
        if (magic[0] == 'M' && magic[1] == 'Z') {
            // Programme Windows (natif ou sous Wine) : lignes du fichier PDB.
            if (auto pdb = pdbForModule(proc_, mod->base, mod->path)) {
                m->files = pdb->files;
                m->rows.reserve(pdb->lines.size());
                for (const auto& l : pdb->lines) m->rows.push_back({l.rva, l.file, l.line, l.line != 0});
            }
        }
#ifdef DD_HAVE_LIBDW
        else {
            loadLines(mod->path, *m);
            std::stable_sort(m->rows.begin(), m->rows.end(), [](const auto& a, const auto& b) { return a.offset < b.offset; });
        }
#endif
        it = modules_.emplace(key, std::move(m)).first;
    }
    return it->second.get();
}

std::optional<SourceLine> SourceLines::lineAt(uint64_t address)
{
    std::lock_guard lock(mtx_);
    ModuleLines* m = moduleFor(address);
    if (!m || m->rows.empty()) return std::nullopt;
    const uint64_t off = address - m->base;
    auto it = std::upper_bound(m->rows.begin(), m->rows.end(), off, [](uint64_t o, const auto& r) { return o < r.offset; });
    if (it == m->rows.begin()) return std::nullopt;
    --it;
    if (it->line == 0) return std::nullopt;
    // Plusieurs lignes à la même adresse : la dernière l'emporte (déjà le cas avec upper_bound).
    SourceLine s;
    s.file = m->files[it->file];
    s.line = it->line;
    s.address = m->base + it->offset;
    s.statementStart = it->offset == off && it->stmt;
    return s;
}

std::optional<std::string> SourceLines::sourceText(const SourceLine& line)
{
    std::lock_guard lock(mtx_);
    auto it = files_.find(line.file);
    if (it == files_.end()) {
        std::vector<std::string> lines;
        std::ifstream f(line.file);
        if (!f) f.open(hostPath(proc_, line.file)); // chemin Windows d'un PDB, programme sous Wine
        for (std::string s; f && std::getline(f, s);) {
            if (!s.empty() && s.back() == '\r') s.pop_back();
            lines.push_back(std::move(s));
        }
        it = files_.emplace(line.file, std::move(lines)).first;
    }
    if (line.line == 0 || line.line > it->second.size()) return std::nullopt;
    return it->second[line.line - 1];
}

} // namespace cm
