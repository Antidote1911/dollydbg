#include "debugfile.hpp"

#ifdef DD_HAVE_LIBDW

#include "patcher.hpp"

#include <algorithm>
#include <array>
#include <filesystem>
#include <cstring>

#include <elf.h>
#include <elfutils/libdwelf.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace cm {

namespace {

struct Section {
    std::string name;
    std::vector<char> data;
};

// ELF réduit à un segment, qui donne la base, et aux sections de débogage.
template <typename Ehdr, typename Phdr, typename Shdr>
std::vector<char> wrap(const std::vector<Section>& sections, uint64_t base, uint64_t size, unsigned char elfClass, uint16_t machine)
{
    std::string names(1, '\0');
    std::vector<Shdr> headers(1);
    std::vector<char> out(sizeof(Ehdr) + sizeof(Phdr));
    auto append = [&](const std::string& name, uint32_t type, const char* data, size_t n) {
        out.resize((out.size() + 15) / 16 * 16);
        Shdr h{};
        h.sh_name = static_cast<uint32_t>(names.size());
        h.sh_type = type;
        h.sh_offset = out.size();
        h.sh_size = n;
        h.sh_addralign = 1;
        names.append(name).push_back('\0');
        headers.push_back(h);
        out.insert(out.end(), data, data + n);
    };
    for (const Section& s : sections) append(s.name, SHT_PROGBITS, s.data.data(), s.data.size());
    const std::string all = names + ".shstrtab" + '\0';
    append(".shstrtab", SHT_STRTAB, all.data(), all.size());
    out.resize((out.size() + 15) / 16 * 16);

    Ehdr e{};
    std::memcpy(e.e_ident, ELFMAG, SELFMAG);
    e.e_ident[EI_CLASS] = elfClass;
    e.e_ident[EI_DATA] = ELFDATA2LSB;
    e.e_ident[EI_VERSION] = EV_CURRENT;
    e.e_type = ET_EXEC;
    e.e_machine = machine;
    e.e_version = EV_CURRENT;
    e.e_phoff = sizeof(Ehdr);
    e.e_shoff = static_cast<decltype(e.e_shoff)>(out.size());
    e.e_ehsize = sizeof(Ehdr);
    e.e_phentsize = sizeof(Phdr);
    e.e_phnum = 1;
    e.e_shentsize = sizeof(Shdr);
    e.e_shnum = static_cast<uint16_t>(headers.size());
    e.e_shstrndx = static_cast<uint16_t>(headers.size() - 1);
    Phdr p{};
    p.p_type = PT_LOAD;
    p.p_flags = PF_R | PF_X;
    p.p_vaddr = p.p_paddr = static_cast<decltype(p.p_vaddr)>(base);
    p.p_memsz = static_cast<decltype(p.p_memsz)>(size);
    p.p_align = 0x1000;
    std::memcpy(out.data(), &e, sizeof e);
    std::memcpy(out.data() + sizeof e, &p, sizeof p);
    const auto* raw = reinterpret_cast<const char*>(headers.data());
    out.insert(out.end(), raw, raw + headers.size() * sizeof(Shdr));
    return out;
}

} // namespace

DebugFile::DebugFile(const std::string& path)
{
    fd_ = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd_ < 0) return;
    elf_version(EV_CURRENT);
    char magic[2] = {};
    if (::pread(fd_, magic, 2, 0) == 2 && magic[0] == 'M' && magic[1] == 'Z') {
        pe_ = true;
        if (wrapPe(fd_, path)) elf_ = elf_memory(image_.data(), image_.size());
    } else {
        elf_ = elf_begin(fd_, ELF_C_READ_MMAP, nullptr);
    }
    size_t n = 0;
    if (!elf_ || elf_getphdrnum(elf_, &n) != 0) return;
    for (size_t i = 0; i < n; ++i) {
        GElf_Phdr ph;
        if (gelf_getphdr(elf_, int(i), &ph) && ph.p_type == PT_LOAD) low_ = std::min(low_.value_or(UINT64_MAX), uint64_t(ph.p_vaddr) & ~uint64_t(0xFFF));
    }
}

DebugFile::~DebugFile()
{
    if (dw_) dwarf_end(dw_);
    if (elf_) elf_end(elf_);
    if (fd_ >= 0) ::close(fd_);
}

Dwarf* DebugFile::dwarf()
{
    if (!dwTried_ && elf_) dw_ = dwarf_begin_elf(elf_, DWARF_C_READ, nullptr);
    dwTried_ = true;
    return dw_;
}

Dwarf_CFI* DebugFile::cfi()
{
    if (!elf_ || !low_) return nullptr;
    if (!pe_) return dwarf_getcfi_elf(elf_); // .eh_frame
    return dwarf() ? dwarf_getcfi(dw_) : nullptr; // .debug_frame
}

std::string DebugFile::separateFile() const
{
    const void* id = nullptr;
    const ssize_t n = elf_ ? dwelf_elf_gnu_build_id(elf_, &id) : 0;
    if (n <= 1) return {};
    static const char digits[] = "0123456789abcdef";
    std::string out = "/usr/lib/debug/.build-id/";
    for (ssize_t i = 0; i < n; ++i) {
        const unsigned v = static_cast<const unsigned char*>(id)[i];
        out += digits[v >> 4];
        out += digits[v & 15];
        if (i == 0) out += '/';
    }
    return out + ".debug";
}

// Le contrôle et la lecture du DWARF portent sur le même fichier ouvert.
static bool matchesDebugLink(int fd, uint32_t expected)
{
    struct stat st{};
    if (::fstat(fd, &st) || !S_ISREG(st.st_mode)) return false;
    std::array<uint8_t, 65536> block;
    uint32_t crc = 0;
    for (;;) {
        const auto n = ::read(fd, block.data(), block.size());
        if (n < 0) return false;
        if (!n) return crc == expected;
        crc = crc32(block.data(), size_t(n), crc);
    }
}

bool DebugFile::wrapPe(int fd, const std::string& path)
{
    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size < 0x40) return false;
    const auto fileSize = static_cast<uint64_t>(st.st_size);
    auto read = [&](uint64_t at, void* to, size_t n) { return at <= fileSize && n <= fileSize - at && ::pread(fd, to, n, static_cast<off_t>(at)) == static_cast<ssize_t>(n); };
    auto number = [&](uint64_t at, size_t n) {
        uint64_t v = 0;
        return read(at, &v, n) ? v : 0;
    };
    const uint64_t pe = number(0x3C, 4);
    if (number(pe, 4) != 0x4550) return false;
    const uint64_t machine = number(pe + 4, 2), count = number(pe + 6, 2), symbols = number(pe + 12, 4), symbolCount = number(pe + 16, 4);
    const uint64_t optional = pe + 24, table = optional + number(pe + 20, 2);
    const bool is64 = number(optional, 2) == 0x20B;
    if ((is64 && machine != 0x8664) || (!is64 && machine != 0x14C)) return false;
    const uint64_t base = is64 ? number(optional + 24, 8) : number(optional + 28, 4), size = number(optional + 56, 4);

    // Noms de plus de huit lettres : « /123 », place dans la table de noms qui suit les symboles COFF.
    const uint64_t strings = symbols + symbolCount * 18;
    std::vector<Section> sections;
    bool info = false;
    std::string link;
    uint32_t checksum = 0;
    for (uint64_t i = 0; i < count; ++i) {
        const uint64_t at = table + i * 40;
        char name[9] = {};
        if (!read(at, name, 8)) return false;
        std::string full = name;
        if (name[0] == '/' && symbols) {
            char longName[64] = {};
            const uint64_t from = strings + std::strtoull(name + 1, nullptr, 10);
            if (from >= fileSize || !read(from, longName, std::min<uint64_t>(sizeof longName - 1, fileSize - from))) continue;
            full = longName;
        }
        if (!full.starts_with(".debug_") && full != ".gnu_debuglink") continue;
        const uint64_t virtualSize = number(at + 8, 4), rawSize = number(at + 16, 4), raw = number(at + 20, 4);
        const uint64_t used = virtualSize ? std::min(virtualSize, rawSize) : rawSize; // sans le remplissage
        if (!used || raw > fileSize || used > fileSize - raw) continue;
        if (full == ".gnu_debuglink") {
            if (path.empty() || used < 8 || used > 4096) continue;
            std::string payload(used, 0);
            if (!read(raw, payload.data(), payload.size())) continue;
            const auto end = payload.find('\0');
            if (end == std::string::npos || !end || end > 255) continue;
            const auto crcAt = (end + 4) & ~size_t(3);
            const auto nameOnly = payload.substr(0, end);
            if (crcAt + 4 > used || nameOnly == "." || nameOnly == ".." || nameOnly.find_first_of("/\\:") != std::string::npos) continue;
            link = nameOnly;
            std::memcpy(&checksum, payload.data() + crcAt, 4);
            continue;
        }
        Section s{full, std::vector<char>(used)};
        if (!read(raw, s.data.data(), used)) continue;
        info |= full == ".debug_info";
        sections.push_back(std::move(s));
    }
    if (!info && !link.empty()) {
        const auto dir = std::filesystem::path(path).parent_path();
        for (const auto& candidate : {dir / link, dir / ".debug" / link}) {
            const int debug = ::open(candidate.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
            if (debug < 0) continue;
            // Une seule indirection. Le second fichier ne peut pas renvoyer vers le premier.
            const bool ok = matchesDebugLink(debug, checksum) && wrapPe(debug, {});
            ::close(debug);
            if (ok) return true;
        }
    }
    if (!info) return false;
    image_ = is64 ? wrap<Elf64_Ehdr, Elf64_Phdr, Elf64_Shdr>(sections, base, size, ELFCLASS64, EM_X86_64)
                  : wrap<Elf32_Ehdr, Elf32_Phdr, Elf32_Shdr>(sections, base, size, ELFCLASS32, EM_386);
    return true;
}

} // namespace cm

#endif
