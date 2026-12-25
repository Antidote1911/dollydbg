// Tests de l'éditeur hexadécimal (partie sans interface) : sources, historique, recherche, inspecteur,
// sommes de contrôle, types de fichiers et modèles de données.
#include "hexcore.hpp"
#include "hexpattern.hpp"
#include "hexreport.hpp"
#include "symbols.hpp"

#ifdef __linux__
#include <elf.h>
#endif

#include <atomic>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <cstring>
#include <random>
#include <string>
#include <unistd.h>

using namespace hex;

static int failures = 0;
#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            std::printf("ÉCHEC %s:%d : %s\n", __FILE__, __LINE__, #cond);                                             \
            ++failures;                                                                                                \
        }                                                                                                              \
    } while (0)

static std::vector<uint8_t> bytes(std::initializer_list<int> l)
{
    std::vector<uint8_t> v;
    for (int b : l) v.push_back(static_cast<uint8_t>(b));
    return v;
}

static const tpl::Node* child(const tpl::Node& n, const std::string& name)
{
    for (const auto& c : n.children)
        if (c->name == name) return c.get();
    return nullptr;
}

#ifdef __linux__
static void testElfFileSymbols()
{
    // ELF32 dont .data est chargée à 0x8049000 mais commence à 0x200 dans le fichier.
    std::vector<uint8_t> file(0x220);
    Elf32_Ehdr eh{};
    std::memcpy(eh.e_ident, ELFMAG, SELFMAG);
    eh.e_ident[EI_CLASS] = ELFCLASS32;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_type = ET_EXEC;
    eh.e_shoff = sizeof(eh);
    eh.e_shentsize = sizeof(Elf32_Shdr);
    eh.e_shnum = 5;
    std::memcpy(file.data(), &eh, sizeof(eh));
    Elf32_Shdr sections[5]{};
    sections[1].sh_type = SHT_PROGBITS;
    sections[1].sh_addr = 0x8049000;
    sections[1].sh_offset = 0x200;
    sections[1].sh_size = 32;
    sections[2].sh_type = SHT_SYMTAB;
    sections[2].sh_offset = 0x100;
    sections[2].sh_entsize = sizeof(Elf32_Sym);
    sections[2].sh_size = 4 * sizeof(Elf32_Sym);
    sections[2].sh_link = 3;
    sections[3].sh_type = SHT_STRTAB;
    sections[3].sh_offset = 0x180;
    sections[3].sh_size = 6;
    sections[4] = sections[1];
    sections[4].sh_type = SHT_NOBITS;
    std::memcpy(file.data() + eh.e_shoff, sections, sizeof(sections));
    std::memcpy(file.data() + 0x180, "\0data", 6);
    Elf32_Sym syms[4]{};
    syms[1].st_shndx = 1;
    syms[1].st_info = ELF32_ST_INFO(STB_GLOBAL, STT_OBJECT);
    syms[1].st_value = sections[1].sh_addr + 7;
    syms[1].st_size = 5;
    syms[1].st_name = 1;
    syms[2] = syms[1];
    syms[2].st_shndx = 4;  // mémoire sans octets dans le fichier
    syms[3] = syms[1];
    syms[3].st_size = 30;  // au-delà de .data
    std::memcpy(file.data() + 0x100, syms, sizeof(syms));
    auto src = FileSource::fromBytes("elf32", std::move(file));
    auto symbols = cm::elfFileSymbols(src->size(), [&](uint64_t off, void* dst, size_t n) { return src->readExact(off, dst, n); });
    CHECK(symbols.size() == 1 && symbols[0].name == "data" && symbols[0].offset == 0x207 && symbols[0].size == 5);
}

static void testOfflineCode()
{
    // Sans table de sections : le point d'entrée doit être dans la partie du PT_LOAD présente sur disque.
    std::vector<uint8_t> file(0x128);
    Elf32_Ehdr eh{};
    std::memcpy(eh.e_ident, ELFMAG, SELFMAG);
    eh.e_ident[EI_CLASS] = ELFCLASS32;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_machine = EM_386;
    eh.e_type = ET_EXEC;
    eh.e_entry = 0x8048103;
    eh.e_phoff = sizeof(eh);
    eh.e_phnum = 1;
    eh.e_phentsize = sizeof(Elf32_Phdr);
    Elf32_Phdr segment{};
    segment.p_type = PT_LOAD;
    segment.p_vaddr = 0x8048100;
    segment.p_offset = 0x100;
    segment.p_filesz = 8;
    segment.p_memsz = 64;
    segment.p_flags = PF_R | PF_X;
    auto index = [&] {
        std::memcpy(file.data(), &eh, sizeof(eh));
        std::memcpy(file.data() + sizeof(eh), &segment, sizeof(segment));
        return cm::elfCodeIndex(file.size(), [&](uint64_t off, void* dest, size_t n) {
            if (off > file.size() || n > file.size() - off) return false;
            std::memcpy(dest, file.data() + off, n);
            return true;
        });
    };
    auto result = index();
    CHECK(result.architecture == cm::ElfCodeIndex::Architecture::X86 && result.functions.size() == 1);
    if (!result.functions.empty()) {
        const auto& entry = result.functions.front();
        CHECK(entry.address == eh.e_entry && entry.offset == 0x103 && entry.length == 5 && !entry.knownSize);
    }
    eh.e_entry += 5;
    CHECK(index().functions.empty());
    eh.e_entry -= 5;
    segment.p_filesz = file.size() - segment.p_offset + 1;
    CHECK(index().functions.empty());
    segment.p_filesz = 8;
    segment.p_flags = PF_R;
    CHECK(index().functions.empty());
    eh.e_machine = EM_ARM;
    CHECK(index().architecture == cm::ElfCodeIndex::Architecture::Unsupported);
    eh.e_machine = EM_386;
    segment.p_flags |= PF_X;
    eh.e_phnum = 2;
    Elf32_Phdr unwind{};
    unwind.p_type = PT_GNU_EH_FRAME;
    unwind.p_offset = 0x110;
    unwind.p_filesz = 20;
    unwind.p_vaddr = 0x8048300;
    std::memcpy(file.data() + eh.e_phoff + sizeof(segment), &unwind, sizeof(unwind));
    const uint8_t header[]{1, 0x1b, 3, 0x3b, 0, 0, 0, 0, 1, 0, 0, 0};
    std::memcpy(file.data() + unwind.p_offset, header, sizeof(header));
    const int32_t delta = -0x1fa; // début de plage 0x8048106 (fichier 0x106)
    std::memcpy(file.data() + unwind.p_offset + sizeof(header), &delta, sizeof(delta));
    result = index();
    CHECK(result.functions.size() == 2);
    if (result.functions.size() == 2) {
        CHECK(result.functions[0].length == 3 && result.functions[0].offset == 0x103);
        const auto& range = result.functions[1];
        CHECK(range.origin == cm::ElfCodeRange::Origin::Unwind && range.offset == 0x106 && range.address == 0x8048106 && !range.knownSize);
    }
    file[unwind.p_offset + 8] = 2;  // table tronquée
    CHECK(index().functions.size() == 1);
    file[unwind.p_offset + 8] = 1;
    file[unwind.p_offset + 3] = 0xff; // aucune table
    CHECK(index().functions.size() == 1);
}
#endif

static std::vector<uint8_t> content(const ByteSource& src)
{
    std::vector<uint8_t> v(static_cast<size_t>(src.size()));
    CHECK(src.read(0, v.data(), v.size()) == v.size());
    return v;
}

static std::vector<uint8_t> diskContent(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), {}};
}

// Dossier de travail effacé à la sortie.
struct TestDir {
    std::filesystem::path path;
    explicit TestDir(const char* name) : path(std::filesystem::temp_directory_path() / (name + std::to_string(::getpid())))
    {
        std::filesystem::create_directories(path);
    }
    ~TestDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

// Plus de 4 Gio (fichier creux : presque rien sur le disque) : modifié, annulé et enregistré sans être chargé.
static void testLargeFile()
{
    std::printf("== gros fichier\n");
    namespace fs = std::filesystem;
    const TestDir dir("dollydbg_hex_large_");
    const fs::path path = dir.path / "f.bin";
    const uint64_t end = (5ull << 30) + 7;
    { std::ofstream(path, std::ios::binary).put('A'); }
    std::error_code ec;
#ifdef _WIN32
    const uint64_t size = (256ull << 20) + 7; // NTFS : pas creux par défaut
    (void)end;
#else
    const uint64_t size = end;
#endif
    fs::resize_file(path, size - 1, ec);
    CHECK(!ec);
    { std::ofstream(path, std::ios::binary | std::ios::app).put('Z'); }
    std::string err;
    auto src = FileSource::open(path.string(), &err);
    CHECK(src && src->streamed() && src->size() == size && !src->readOnly());
    if (!src) return;
    uint8_t b[4] = {};
    CHECK(src->read(size - 1, b, 1) == 1 && b[0] == 'Z');
    CHECK(src->read(size - 1, b, 2) == 1);
    EditHistory h(*src);

    // Octets remplacés : écrits sur place (même fichier, pas de copie).
    CHECK(h.overwrite(size - 3, bytes({1, 2}), &err));
    const auto frozen = src->snapshot();
    int calls = 0;
    CHECK(src->save(&err, [&](double) { ++calls; return true; }) && !calls);
    h.markSaved();
    CHECK(fs::file_size(path) == size && !h.dirty());
    {
        std::ifstream in(path, std::ios::binary);
        in.seekg(static_cast<std::streamoff>(size - 3));
        CHECK(in.get() == 1 && in.get() == 2 && in.get() == 'Z');
    }
    CHECK(h.undo(&err) == size - 3 && src->read(size - 3, b, 2) == 2 && !b[0] && !b[1] && h.dirty());
    CHECK(h.redo(&err) && !h.dirty());

    // Presque tout supprimé d'un coup, puis annulé : rien n'est copié en mémoire.
    CHECK(h.erase(1, size - 2, &err) && src->size() == 2);
    CHECK(src->read(0, b, 2) == 2 && b[0] == 'A' && b[1] == 'Z');
    CHECK(frozen->size() == size && frozen->read(size - 1, b, 1) == 1 && b[0] == 'Z');
    // Enregistré ainsi, l'ancien contenu reste annulable.
    CHECK(src->save(&err) && fs::file_size(path) == 2 && diskContent(path) == bytes({'A', 'Z'}));
    h.markSaved();
    CHECK(h.undo(&err) == 1 && src->size() == size && src->read(size - 3, b, 3) == 3 && b[0] == 1 && b[1] == 2 && b[2] == 'Z');
    // Copie complète arrêtée : pas de message, fichier intact, document toujours modifié.
    err = "x";
    CHECK(!src->save(&err, [](double) { return false; }) && err.empty() && h.dirty());
    CHECK(fs::file_size(path) == 2 && !fs::exists(dir.path / "f.bin.dollydbg-tmp"));
    CHECK(!h.erase(size, 1, &err) && !h.erase(1, ~0ull, &err) && !h.insert(size + 1, bytes({1}), &err));
}

// Le modèle par morceaux doit se comporter exactement comme un simple tableau d'octets.
static void testLargeFileRandom()
{
    std::printf("== gros fichier : suite aléatoire\n");
    namespace fs = std::filesystem;
    const TestDir dir("dollydbg_hex_random_");
    const fs::path path = dir.path / "f.bin";
    std::minstd_rand rng(1911);
    auto below = [&](uint64_t n) { return n ? rng() % n : 0; };
    auto random = [&](size_t n) {
        std::vector<uint8_t> v(n);
        for (auto& c : v) c = static_cast<uint8_t>(rng());
        return v;
    };
    const auto start = random(3 << 20); // plus que le seuil (1 Mio) des suppressions gardées sans copie
    { std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(start.data()), static_cast<std::streamsize>(start.size())); }
    std::string err;
    auto big = FileSource::open(path.string(), &err, false, 0);
    auto small = FileSource::fromBytes("t", start);
    CHECK(big && big->streamed() && !small->streamed());
    if (!big) return;
    EditHistory a(*big), b(*small);
    std::shared_ptr<const ByteSource> frozen;
    std::vector<uint8_t> frozenBytes;
    int saves = 0;
    for (int i = 0; i < 3000 && !failures; ++i) {
        const uint64_t size = small->size(), at = below(size + 1);
        const uint64_t op = below(100);
        if (op < 35) {
            const auto v = random(1 + below(i % 50 ? 20 : 5000));
            CHECK(a.overwrite(at, v, &err) == b.overwrite(at, v, &err));
        } else if (op < 55) {
            const auto v = random(1 + below(i % 50 ? 20 : 60000));
            CHECK(a.insert(at, v, &err) && b.insert(at, v, &err));
        } else if (op < 70) {
            const uint64_t n = std::min<uint64_t>(size - at, 1 + below(op == 55 ? 2 << 20 : 300));
            CHECK(a.erase(at, n, &err) == b.erase(at, n, &err));
        } else if (op < 85) CHECK(a.undo(&err) == b.undo(&err));
        else if (op < 93) CHECK(a.redo(&err) == b.redo(&err));
        else if (op < 95) {
            a.beginGroup();
            b.beginGroup();
            for (int k = 0; k < 5; ++k) {
                const uint64_t where = below(small->size() + 1);
                const auto v = random(3);
                CHECK(a.overwrite(where, v, &err) && b.overwrite(where, v, &err));
                CHECK(a.insert(where, v, &err) && b.insert(where, v, &err));
            }
            a.endGroup();
            b.endGroup();
        } else if (op < 97) {
            if (frozen) CHECK(content(*frozen) == frozenBytes);
            frozen = big->snapshot();
            frozenBytes = small->bytes();
            CHECK(big->save(&err) && diskContent(path) == small->bytes());
            frozen.reset(); // un enregistrement sur place peut changer les octets d'un instantané
            a.markSaved();
            b.markSaved();
            ++saves;
        } else if (!frozen) {
            frozen = big->snapshot();
            frozenBytes = small->bytes();
        }
        CHECK(big->size() == small->size() && a.dirty() == b.dirty() && a.modifiedCount() == b.modifiedCount());
        std::vector<uint8_t> x(200), y(200);
        std::vector<bool> okX, okY;
        const uint64_t look = below(size + 50);
        CHECK(big->read(look, x.data(), x.size(), &okX) == small->read(look, y.data(), y.size(), &okY) && x == y && okX == okY);
        if (i % 25 == 0) CHECK(content(*big) == small->bytes());
    }
    CHECK(saves > 10);
    while (b.canUndo() && !failures) CHECK(a.undo(&err) == b.undo(&err));
    CHECK(!a.canUndo() && content(*big) == small->bytes() && small->bytes() == start);

    // Fichier remplacé par un autre programme : pas d'écriture sur place dans ce nouveau fichier.
    CHECK(big->save(&err));
    a.markSaved();
    { std::ofstream(dir.path / "autre", std::ios::binary) << std::string(start.size(), 'x'); }
    std::error_code ec;
    fs::rename(dir.path / "autre", path, ec);
    if (!ec) {
        CHECK(a.overwrite(0, bytes({9}), &err) && big->save(&err));
        auto expected = start;
        expected[0] = 9;
        CHECK(diskContent(path) == expected);
    }
    // Fichier raccourci par un autre programme : enregistrer échoue au lieu d'écrire des zéros.
    fs::resize_file(path, 1000, ec);
    CHECK(!ec && a.insert(0, bytes({1}), &err) && !big->save(&err) && !err.empty() && fs::file_size(path) == 1000);

    // 100 000 remplacements de taille différente : l'arbre reste équilibré.
    { std::ofstream(path, std::ios::binary) << std::string(1 << 20, 'x'); }
    auto many = FileSource::open(path.string(), &err, false, 0);
    EditHistory h(*many);
    int notified = 0;
    h.changed = [&] { ++notified; };
    h.beginGroup();
    for (int i = 100000; i-- > 0;) {
        h.erase(static_cast<uint64_t>(i) * 10, 1, &err);
        h.insert(static_cast<uint64_t>(i) * 10, bytes({'a', 'b'}), &err);
    }
    h.endGroup();
    CHECK(many->size() == (1 << 20) + 100000 && notified == 1);
    CHECK(h.undo(&err) && content(*many) == std::vector<uint8_t>(1 << 20, 'x') && !h.dirty());
}

// Report de changements : changements de A vers B, emplacements dans C, similitude et blocs communs.
static std::vector<uint8_t> text(const char* s) { return std::vector<uint8_t>(s, s + std::strlen(s)); }

static std::vector<report::Candidate> locateOnly(const char* a, const char* b, const std::vector<uint8_t>& c)
{
    static const std::atomic<bool> run{false};
    const auto va = text(a), vb = text(b);
    const auto edits = report::changes(va, vb);
    CHECK(edits.size() == 1);
    if (edits.size() != 1) return {};
    return report::Locator(va, vb, edits[0], 16).locate(c, run);
}

// Les trois fichiers de l'exemple proposé par l'outil (mêmes octets que dans reporttool.cpp).
static void reportSample(std::vector<uint8_t>& a, std::vector<uint8_t>& b, std::vector<uint8_t>& c)
{
    a.assign(1024, 0);
    uint32_t n = 0x14acc3e2u;
    for (auto& v : a) {
        n ^= n << 13;
        n ^= n >> 17;
        n ^= n << 5;
        v = static_cast<uint8_t>(n);
    }
    std::memcpy(a.data(), "DOLLYDBG\0\x01\0\0DATA", 16);
    std::memcpy(a.data() + 48, "REPORT-HEXA-2026", 16);
    b = a;
    std::memcpy(b.data() + 48, "EDIT", 4);
    b[105] = 0xAA;
    b[106] = 0xBB;
    b[207] = 0x42;
    std::memcpy(b.data() + 333, "NEW", 3);
    b[475] = 0x76;
    c = text("DOLLYDBG VERSION 2......");
    c.insert(c.end(), a.begin(), a.end());
    c[24 + 43] ^= 0x40;
    c[24 + 207] = 0x42;
    c[24 + 334] ^= 0xFF;
    c.insert(c.end(), c.begin() + 24 + 440, c.begin() + 24 + 512);
}

static void testReport()
{
    using namespace report;
    std::printf("== report de changements\n");
    static const std::atomic<bool> run{false};
    {
        const auto edits = changes(text("12a45bcd90"), text("12A45BCD90"));
        CHECK((edits == std::vector<Change>{{{2, 3}, {2, 3}}, {{5, 8}, {5, 8}}}));
        CHECK(changes(text("same"), text("same")).empty() && changes({}, {}).empty());
    }
    {
        // Le contexte, décalé dans C, l'emporte sur un leurre placé à la même adresse.
        const auto hits = locateOnly("abcdefgh-OLD-ijklmnop", "abcdefgh-NEW-ijklmnop", text("aaaaaaaa-OLD-aaaaaaaa|abcXefgh-OLD-ijklmnop"));
        CHECK(!hits.empty() && hits[0].pos == 31 && hits[0].state == State::Original && hits[0].matching == 17 && hits[0].score >= 90);
    }
    {
        const char *a = "abcdefgh-1234-ijklmnop", *b = "abcdefgh-ABCD-ijklmnop";
        auto hits = locateOnly(a, b, text("xxabcdefgh-WXYZ-ijklmnop"));
        CHECK(!hits.empty() && hits[0].pos == 11 && hits[0].state == State::Conflict && hits[0].score == 80 && hits[0].weak());
        hits = locateOnly(a, b, text(b));
        CHECK(!hits.empty() && hits[0].state == State::Applied);
        CHECK(locateOnly(a, b, text("completely unrelated bytes")).empty() && locateOnly(a, b, {}).empty());
    }
    {
        const auto hits = locateOnly("prefix-1-suffix", "prefix-2-suffix", text("prefix-1-suffix!prefix-1-suffix"));
        CHECK(hits.size() >= 2 && hits[0].pos == 7 && hits[1].pos == 23 && hits[0].score == hits[1].score && ambiguous(hits));
    }
    {
        // Les voisins qui changent eux aussi entre A et B ne comptent pas.
        const auto a = text("0123456789abcdefgh"), b = text("012X4Y6789abcdefgh");
        const auto edits = changes(a, b);
        CHECK(edits.size() == 2);
        const auto hits = Locator(a, b, edits[1], 16).locate(text("---012X456789abcdefgh"), run);
        CHECK(!hits.empty() && hits[0].pos == 8 && hits[0].score == 100);
    }
    {
        // Insertion et suppression, à faire ou déjà présentes dans C.
        const char *a = "left--right", *b = "left-HELLO-right";
        for (const auto& [src, dst] : {std::pair{a, b}, std::pair{b, a}}) {
            auto c = text("...");
            const auto s = text(src), d = text(dst);
            c.insert(c.end(), s.begin(), s.end());
            auto hits = locateOnly(src, dst, c);
            CHECK(!hits.empty() && hits[0].pos == 8 && hits[0].state == State::Original);
            c = text("...");
            c.insert(c.end(), d.begin(), d.end());
            hits = locateOnly(src, dst, c);
            CHECK(!hits.empty() && hits[0].pos == 8 && hits[0].state == State::Applied);
        }
        auto hits = locateOnly("", "abc", {});
        CHECK(!hits.empty() && hits[0].state == State::Original);
        hits = locateOnly("abc", "", {});
        CHECK(!hits.empty() && hits[0].state == State::Applied);
    }
    {
        const auto a = text("abc|abcdefghijklm|123|end"), b = text("abcXY|abcdefghijklm|XYZ|end");
        const auto edits = changes(a, b);
        CHECK(edits.size() == 2);
        if (edits.size() == 2) {
            CHECK((edits[0].before == Span{3, 3}) && edits[0].after.size() == 2 && !std::memcmp(b.data() + edits[0].after.begin, "XY", 2));
            CHECK(edits[1].before.size() == 3 && !std::memcmp(a.data() + edits[1].before.begin, "123", 3));
            CHECK(edits[1].after.size() == 3 && !std::memcmp(b.data() + edits[1].after.begin, "XYZ", 3));
        }
    }
    {
        // Gros fichier (recherche par motifs) : position non alignée, valeur différente de A et de B.
        const char* a = "abcdefghijklmnop!qrstuvwxyz012345";
        std::vector<uint8_t> c(220000, 0);
        const size_t pos = 178331;
        std::memcpy(c.data() + pos, a, std::strlen(a));
        c[pos + 16] = '%';
        c[pos + 14] = 0;
        c[pos + 19] = 0;
        const auto hits = locateOnly(a, "abcdefghijklmnop?qrstuvwxyz012345", c);
        CHECK(hits.size() == 1 && hits[0].pos == pos + 16 && hits[0].state == State::Conflict && hits[0].matching == 30);
    }
    {
        // L'exemple : cinq changements, retrouvés 24 octets plus loin dans C.
        std::vector<uint8_t> a, b, c;
        reportSample(a, b, c);
        const auto edits = changes(a, b);
        CHECK(edits.size() == 5);
        if (edits.size() == 5) {
            std::vector<std::vector<Candidate>> found;
            for (const auto& e : edits) found.push_back(Locator(a, b, e, 16).locate(c, run));
            CHECK((edits[0].before == Span{48, 52}));
            CHECK(!found[0].empty() && found[0][0].pos == 0x48 && found[0][0].state == State::Original && !found[0][0].weak() && !ambiguous(found[0]));
            CHECK(found[0][0].matching + 1 == found[0][0].context); // un voisin propre à C
            CHECK(!found[1].empty() && found[1][0].pos == 24 + 105 && found[1][0].score == 100);
            CHECK(!found[2].empty() && found[2][0].pos == 24 + 207 && found[2][0].state == State::Applied);
            CHECK(!found[3].empty() && found[3][0].pos == 24 + 333 && found[3][0].state == State::Conflict);
            CHECK(found[4].size() >= 2 && ambiguous(found[4]) && found[4][0].pos == 24 + 475 && found[4][1].pos == 24 + 1024 + 35);
            const auto chosen = Locator(a, b, edits[0], 16).at(c, 0, true);
            CHECK(chosen && chosen->state == State::Conflict && chosen->weak());
        }
    }
    {
        // Similitude : les jokers ne comptent pas, le seuil arrondit vers le bas le nombre d'écarts tolérés.
        std::string err;
        SearchQuery q;
        q.text = "41 ?? 43 44";
        const auto pattern = compilePattern(q, &err);
        CHECK(pattern.has_value());
        const auto first = FileSource::fromBytes("a", text("ABXD")), second = FileSource::fromBytes("b", text("__ABCD"));
        auto r = findSimilar(*first, *pattern, 0, first->size(), 66);
        CHECK(r.compared == 3 && r.total == 1 && r.hits.size() == 1 && r.hits[0].offset == 0 && r.hits[0].matching == 2);
        CHECK(findSimilar(*first, *pattern, 0, first->size(), 67).total == 0);
        r = findSimilar(*second, *pattern, 0, second->size(), 66);
        CHECK(r.total == 1 && r.hits[0].offset == 2 && r.hits[0].matching == 3);
        CHECK(findSimilar(*second, *pattern, 0, second->size(), 100).hits.size() == 1);
        // Un meilleur résultat arrivé après la limite prend la place d'un moins bon.
        std::vector<uint8_t> data(4096 + 5, 1);
        data.push_back(2);
        q.text = "01 02";
        const auto many = FileSource::fromBytes("c", data);
        r = findSimilar(*many, *compilePattern(q, &err), 0, many->size(), 50);
        CHECK(r.hits.size() == 4096 && r.total == 4096 + 5 && r.hits[0].offset == 4096 + 4 && r.hits[0].matching == 2);
        // À cheval sur deux blocs de lecture (1 Mio).
        std::vector<uint8_t> big((1 << 20) + 64, 0);
        std::memcpy(big.data() + (1 << 20) - 3, "needle", 6);
        q.kind = SearchKind::Text;
        q.text = "nEEdle";
        q.caseSensitive = true;
        const auto large = FileSource::fromBytes("d", big);
        r = findSimilar(*large, *compilePattern(q, &err), 0, large->size(), 60);
        CHECK(r.total == 1 && r.hits[0].offset == (1 << 20) - 3 && r.hits[0].matching == 4);
        bool stop = true;
        CHECK(findSimilar(*large, *compilePattern(q, &err), 0, large->size(), 60, 4096, [&] { return stop; }).hits.empty());
    }
    {
        const auto x = FileSource::fromBytes("x", text("abc_efff")), y = FileSource::fromBytes("y", text("abc9efffg")),
                   z = FileSource::fromBytes("z", text("abc0efff"));
        uint64_t total = 0;
        auto blocks = commonBlocks({x.get(), y.get(), z.get()}, 3, 4096, &total);
        CHECK(total == 2 && blocks.size() == 2 && blocks[0].offset == 0 && blocks[0].length == 3 && blocks[1].offset == 4 && blocks[1].length == 4);
        blocks = commonBlocks({x.get(), y.get(), z.get()}, 4, 4096, &total);
        CHECK(total == 1 && blocks.size() == 1 && blocks[0].offset == 4);
        CHECK(commonBlocks({x.get()}, 1).empty());
    }
}

int main()
{
    testReport();
#ifdef __linux__
    testElfFileSymbols();
    testOfflineCode();
#endif
    testLargeFile();
    testLargeFileRandom();

    std::printf("== recherche\n");
    {
        std::vector<uint8_t> data(3 << 20, 0); // plus grand qu'un bloc de recherche (1 Mio)
        const uint64_t at[] = {5, 0xFFFFE, (1 << 20) + 3, (3 << 20) - 4};
        for (uint64_t a : at) std::memcpy(data.data() + a, "\xDE\xAD\xBE\xEF", 4);
        std::memcpy(data.data() + 100, "Hello", 5);
        auto src = FileSource::fromBytes("t", data);
        std::string err;
        auto p = compilePattern({SearchKind::Hex, "DE AD ?? EF"}, &err);
        CHECK(p.has_value());
        auto all = findAll(*src, *p, 0, src->end());
        CHECK(all.size() == 4);
        for (size_t i = 0; i < all.size() && i < 4; ++i) CHECK(all[i] == at[i]);
        CHECK(findNext(*src, *p, 6) == 0xFFFFE); // à cheval sur deux blocs
        CHECK(findNext(*src, *p, 0xFFFFE) == 0xFFFFE);
        CHECK(findNext(*src, *p, (3 << 20), true) == (3 << 20) - 4);
        CHECK(findNext(*src, *p, (3 << 20) - 4, true) == (1 << 20) + 3);
        CHECK(findNext(*src, *p, 5, true) == std::nullopt);
        auto nib = compilePattern({SearchKind::Hex, "D? A?"}, &err);
        CHECK(nib && findNext(*src, *nib, 0) == 5);
        auto txt = compilePattern({SearchKind::Text, "hello"}, &err);
        CHECK(txt && findNext(*src, *txt, 0) == 100);
        SearchQuery cs{SearchKind::Text, "hello"};
        cs.caseSensitive = true;
        CHECK(findNext(*src, *compilePattern(cs, &err), 0) == std::nullopt);
        SearchQuery iq{SearchKind::Integer, "0xEFBEADDE"};
        CHECK(findNext(*src, *compilePattern(iq, &err), 0) == 5);
        iq.bigEndian = true;
        iq.text = "-559038737"; // 0xDEADBEEF signé
        CHECK(findNext(*src, *compilePattern(iq, &err), 0) == 5);
        CHECK(!compilePattern({SearchKind::Hex, "?? ??"}, &err));
        CHECK(!compilePattern({SearchKind::Hex, "ABC"}, &err));
        auto u16 = compilePattern({SearchKind::TextUtf16, "Hé"}, &err);
        CHECK(u16 && u16->bytes == bytes({'H', 0, 0xE9, 0}));
    }

    std::printf("== historique\n");
    {
        auto src = FileSource::fromBytes("t", bytes({0, 1, 2, 3, 4, 5}));
        EditHistory h(*src);
        std::string err;
        CHECK(h.overwrite(1, bytes({0xAA, 0xBB}), &err));
        CHECK(src->bytes() == bytes({0, 0xAA, 0xBB, 3, 4, 5}));
        CHECK(h.modified(1) && h.modified(2) && !h.modified(3));
        CHECK(h.insert(0, bytes({9, 9}), &err));
        CHECK(src->size() == 8);
        CHECK(h.erase(7, 1, &err));
        CHECK(src->bytes() == bytes({9, 9, 0, 0xAA, 0xBB, 3, 4}));
        h.beginGroup();
        CHECK(h.overwrite(0, bytes({1}), &err));
        CHECK(h.overwrite(1, bytes({2}), &err));
        h.endGroup();
        CHECK(h.undo(&err) == 0); // le groupe en une fois
        CHECK(src->bytes() == bytes({9, 9, 0, 0xAA, 0xBB, 3, 4}));
        CHECK(h.undo(&err) == 7);
        CHECK(h.undo(&err) == 0);
        CHECK(h.undo(&err) == 1);
        CHECK(src->bytes() == bytes({0, 1, 2, 3, 4, 5}));
        CHECK(!h.canUndo() && h.canRedo());
        CHECK(!h.dirty()); // tout annulé : état d'origine
        CHECK(!h.modified(1));
        CHECK(h.redo(&err) == 1);
        CHECK(src->bytes() == bytes({0, 0xAA, 0xBB, 3, 4, 5}));
        CHECK(h.dirty());
        h.markSaved();
        CHECK(!h.dirty() && !h.modified(1));
        CHECK(h.overwrite(5, bytes({0x10}), &err) && h.overwrite(5, bytes({0x1F}), &err, true));
        CHECK(src->bytes()[5] == 0x1F && h.undo(&err) == 5 && src->bytes()[5] == 5 && !h.dirty()); // fusion : une annulation
        CHECK(h.undo(&err) == 1 && h.dirty());
        CHECK(h.redo(&err) == 1 && !h.dirty());
        CHECK(h.undo(&err) == 1);
        CHECK(h.overwrite(0, bytes({7}), &err) && h.dirty()); // autre branche : l'état enregistré est perdu
        CHECK(h.undo(&err) == 0 && h.dirty());
        // Saisie à la fin : le fichier grandit, et l'annuler le raccourcit.
        const auto before = src->bytes();
        CHECK(h.overwrite(5, bytes({1, 2, 3}), &err) && src->size() == 8);
        CHECK(h.undo(&err) == 5 && src->bytes() == before);
        CHECK(h.overwrite(6, bytes({0x40}), &err) && h.overwrite(6, bytes({0x41}), &err, true) && src->bytes()[6] == 0x41);
        CHECK(h.undo(&err) == 6 && src->bytes() == before);
        // Plages modifiées : soudées, comptées une fois, coupées par une annulation.
        h.clear();
        CHECK(h.overwrite(0, bytes({1, 1}), &err) && h.overwrite(2, bytes({1, 1}), &err) && h.overwrite(1, bytes({1, 1}), &err));
        CHECK(h.modifiedCount() == 4 && h.undo(&err) && h.modifiedCount() == 2 && h.modified(0) && !h.modified(1) && !h.modified(2) && h.modified(3));
    }

    std::printf("== inspecteur\n");
    {
        auto src = FileSource::fromBytes("t", bytes({0x00, 0x00, 0x80, 0x3F, 0xE5, 0x8E, 0x26, 0x00, 0, 0, 0, 0, 0, 0, 0, 0}));
        auto get = [](const std::vector<Inspected>& v, const char* id) {
            for (const auto& i : v)
                if (i.id == id) return i.value;
            return std::string("?");
        };
        auto v = inspect(*src, 0, false, false);
        CHECK(get(v, "f32") == "1");
        CHECK(get(v, "u32") == "1065353216");
        CHECK(get(v, "u16") == "0");
        auto w = inspect(*src, 4, false, false);
        CHECK(get(w, "uleb") == "624485"); // exemple de Wikipédia : E5 8E 26
        CHECK(get(w, "i8") == "-27");
        auto be = inspect(*src, 2, true, true);
        CHECK(get(be, "u16") == "0x803F");
        std::string err;
        CHECK(encodeValue("i16", "-2", false, &err) == bytes({0xFE, 0xFF}));
        CHECK(encodeValue("u32", "0x11223344", true, &err) == bytes({0x11, 0x22, 0x33, 0x44}));
        CHECK(!encodeValue("u8", "256", false, &err));
        CHECK(!encodeValue("i8", "200", false, &err));
        CHECK(encodeValue("f32", "1.0", false, &err) == bytes({0, 0, 0x80, 0x3F}));
        CHECK(encodeValue("f16", "1.0", false, &err) == bytes({0, 0x3C}));
        CHECK(encodeValue("bin", "1010", false, &err) == bytes({10}));
        CHECK(encodeValue("u24", "0x010203", false, &err) == bytes({3, 2, 1}));
    }

    std::printf("== enregistrement\n");
    {
        namespace fs = std::filesystem;
        const fs::path dir = fs::temp_directory_path() / "dollydbg-hex-test-\xC3\xA9t\xC3\xA9"; // chemin accentué
        fs::create_directories(dir);
        const fs::path file = dir / "f.bin";
        { std::ofstream(file, std::ios::binary) << "ABCD"; }
        fs::permissions(file, fs::perms::owner_all, fs::perm_options::replace);
        const auto u8 = file.u8string();
        std::string err;
        auto src = FileSource::open(std::string(u8.begin(), u8.end()), &err);
        CHECK(src && src->size() == 4);
        if (src) {
            EditHistory h(*src);
            CHECK(h.overwrite(1, bytes({'x'}), &err) && h.insert(4, bytes({'!'}), &err));
            CHECK(src->save(&err));
            std::ifstream in(file, std::ios::binary);
            std::string got((std::istreambuf_iterator<char>(in)), {});
            CHECK(got == "AxCD!");
#ifndef _WIN32
            CHECK((fs::status(file).permissions() & fs::perms::owner_exec) != fs::perms::none); // droits gardés
#endif
            CHECK(!fs::exists(dir / "f.bin.dollydbg-tmp"));
        }
        fs::remove_all(dir);
    }

    std::printf("== sommes et types\n");
    {
        const char* s = "123456789";
        CHECK(crc32(reinterpret_cast<const uint8_t*>(s), 9) == 0xCBF43926u);
        CHECK(adler32(reinterpret_cast<const uint8_t*>("Wikipedia"), 9) == 0x11E60398u);
        std::vector<uint8_t> all(256);
        for (int i = 0; i < 256; ++i) all[static_cast<size_t>(i)] = static_cast<uint8_t>(i);
        CHECK(entropy(all.data(), all.size()) > 7.99);
        CHECK(entropy(all.data(), 1) == 0);
        const uint8_t png[] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
        CHECK(detectType(png, sizeof png) && detectType(png, sizeof png)->name == "PNG");
        std::vector<uint8_t> elf(64, 0);
        std::memcpy(elf.data(), "\x7F" "ELF\x02", 5);
        elf[16] = 3;
        CHECK(detectType(elf.data(), elf.size())->name == "ELF 64 (dyn)");
        CHECK(formatBytes(bytes({0xDE, 0xAD}), CopyFormat::Python) == "b\"\\xde\\xad\"");
        CHECK(formatBytes(bytes({'M', 'a', 'n'}), CopyFormat::Base64) == "TWFu");
        CHECK(formatBytes(bytes({'M', 'a'}), CopyFormat::Base64) == "TWE=");
        CHECK(parseHexBytes("0xDE, 0xAD be-EF") == bytes({0xDE, 0xAD, 0xBE, 0xEF}));
        CHECK(!parseHexBytes("hello"));
    }

    std::printf("== modèles\n");
    {
        // En-tête : "DDB1", nombre (gros-boutiste) = 2, puis 2 entrées {u16 id; u8 kind; char name[]}.
        std::vector<uint8_t> d = {'D', 'D', 'B', '1', 0, 2, 0x34, 0x12, 2, 'a', 'b', 0, 0x01, 0x00, 0x01, 1, 'z', 0, 0x05};
        auto src = FileSource::fromBytes("t", d);
        const char* tplText = R"(
            #pragma endian little
            enum Kind : u8 { Text = 1, Image };
            bitfield Flags { a : 1; b : 2; rest : 5; };
            struct Entry {
                u16 id;
                Kind kind;
                char name[];
                if (kind == Kind::Image) { u8 extra; }   // absent pour Text
            };
            struct Header {
                char magic[4] [[color("FF0000")]];
                be u16 count;
                Entry entries[count];
            };
            Header header @ 0x00;
            Flags flags;           // après l'en-tête : curseur global inchangé par @, donc à 0
            u8 last @ size() - 1;
        )";
        auto r = tpl::run(tplText, *src, 0);
        CHECK(r.error.empty());
        if (!r.error.empty()) std::printf("   erreur ligne %d : %s\n", r.errorLine, r.error.c_str());
        CHECK(r.roots.size() == 3);
        if (r.roots.size() == 3) {
            const auto& h = *r.roots[0];
            CHECK(h.size == 18);
            CHECK(child(h, "magic") && child(h, "magic")->value == "\"DDB1\"" && child(h, "magic")->color == 0xFF0000);
            CHECK(child(h, "count") && child(h, "count")->u == 2);
            const tpl::Node* e = child(h, "entries");
            CHECK(e && e->children.size() == 2);
            if (e && e->children.size() == 2) {
                const auto& e0 = *e->children[0];
                CHECK(child(e0, "id")->u == 0x1234);
                CHECK(child(e0, "kind")->value == "Image (2)");
                CHECK(child(e0, "name")->value == "\"ab\"");
                CHECK(child(e0, "extra") && child(e0, "extra")->u == 1);
                const auto& e1 = *e->children[1];
                CHECK(child(e1, "kind")->value == "Text (1)");
                CHECK(!child(e1, "extra"));
                CHECK(e1.offset == 13 && e1.size == 5);
            }
            const auto& fl = *r.roots[1];
            CHECK(fl.offset == 0 && fl.kind == tpl::Node::Kind::Bitfield);
            CHECK(child(fl, "a")->u == 0 && child(fl, "b")->u == 2 && child(fl, "rest")->u == ('D' >> 3)); // 'D' = 0x44
            CHECK(r.roots[2]->offset == d.size() - 1 && r.roots[2]->u == 5);
            auto sp = tpl::spans(r);
            CHECK(!sp.empty() && sp.front().offset == 0 && sp.front().color == 0xFF0000);
            // Modification d'un champ.
            std::vector<uint8_t> out;
            std::string err;
            CHECK(tpl::encodeField(*child(*e->children[0], "kind"), "Text", out, &err) && out == bytes({1}));
            CHECK(tpl::encodeField(*child(h, "count"), "258", out, &err) && out == bytes({1, 2}));
        }
        // Les arguments sont évalués dans le contexte appelant, y compris pour un tableau.
        auto records = tpl::run(R"(
            fn twice(n) { return n * 2; }
            struct Bytes(n) { char text[n]; };
            struct Pair(n) { Bytes first(twice(n)); Bytes second(n); };
            be u16 n @ 4;
            Pair items(n)[2];
            Bytes last(n);
        )", *src, 0);
        CHECK(records.error.empty() && records.roots.size() == 3);
        if (records.roots.size() == 3) {
            const auto& items = *records.roots[1];
            CHECK(items.size == 12 && items.children.size() == 2);
            if (items.children.size() == 2) {
                CHECK(items.children[1]->offset == 6);
                CHECK(child(*items.children[0], "first") && child(*items.children[0], "first")->size == 4);
                CHECK(child(*items.children[0], "second") && child(*items.children[0], "second")->size == 2);
            }
            CHECK(records.roots[2]->offset == 12 && records.roots[2]->size == 2);
        }
        auto calls = tpl::run(R"(
            u8 n[choose(3)];
            fn choose(n) { return n == 0 ? 1 : choose(n - 1) + 1; }
        )", *src, 0);
        CHECK(calls.error.empty() && calls.roots.size() == 1 && calls.roots[0]->size == 4);
        for (auto invalid : {"struct S(n) { u8 data[n]; };\nS s[0];",
                             "fn twice(n) { return n * 2; }\nu8 x[twice(1, 2)];",
                             "fn recurse() { return recurse(); }\nu8 x[recurse()];",
                             "struct S(n, n) { u8 x; };",
                             "fn f(n) { return n; } fn f() { return 2; }",
                             "struct S(n) { u8 data[n]; }; S s(1); u8 x[n];"})
            CHECK(!tpl::run(invalid, *src, 0).error.empty());
        auto computed = tpl::run(R"(
            struct Record { u8 raw; let delta = 0x56 - raw; let char letter = raw + delta; };
            Record rows[2]; u8 next;
        )", *src, 0);
        CHECK(computed.error.empty() && computed.roots.size() == 2);
        if (computed.roots.size() == 2) {
            CHECK(computed.roots[1]->offset == 2 && computed.roots[0]->size == 2);
            for (const auto& row : computed.roots[0]->children) {
                const auto* letter = child(*row, "letter");
                CHECK(letter && letter->computed && letter->size == 0 && letter->value == "'V' (0x56)");
                std::vector<uint8_t> bytes;
                CHECK(letter && !tpl::encodeField(*letter, "A", bytes, nullptr) && bytes.empty());
            }
        }
        for (auto invalid : {"let char c = -1;", "let char c = 256;", "let c = 1.5;", "let c = 1; let pos = addressof(c);"})
            CHECK(!tpl::run(invalid, *src, 0).error.empty());
        // Syntaxe 010 : typedef, champs séquentiels, while + FEof, ReadUByte.
        const char* t010b = R"(
            typedef struct { uchar tag; ushort len; } REC;
            typedef unsigned int DW;
            DW magic;
            while (FTell() + 3 <= FileSize()) { REC r; }
        )";
        auto r2 = tpl::run(t010b, *src, 0);
        CHECK(r2.error.empty());
        if (!r2.error.empty()) std::printf("   erreur ligne %d : %s\n", r2.errorLine, r2.error.c_str());
        CHECK(r2.roots.size() == 1 + 5); // 4 + 5*3 = 19 octets
        // Erreurs : ligne signalée, lecture au-delà de la fin.
        auto r3 = tpl::run("u32 a;\nu32 b @ 100;\n", *src, 0);
        CHECK(!r3.error.empty() && r3.errorLine == 2 && r3.roots.size() == 1);
        auto r4 = tpl::run("struct S { u8 x; ", *src, 0);
        CHECK(!r4.error.empty());
        auto r5 = tpl::run("Unknown u;", *src, 0);
        CHECK(!r5.error.empty() && r5.errorLine == 1);
        // Base : modèle appliqué à une adresse.
        auto r6 = tpl::run("u16 id; parentless_check : ;", *src, 6);
        CHECK(!r6.error.empty());
        auto r7 = tpl::run("u16 id; u8 k @ $ ;", *src, 6);
        CHECK(r7.error.empty() && r7.roots.size() == 2 && r7.roots[0]->u == 0x1234 && r7.roots[1]->u == 2);
        // Union, padding, tableau de scalaires, sizeof, addressof, parent.
        auto r8 = tpl::run(R"(
            union U { u32 whole; u8 b[4]; };
            struct Inner { u8 v; u8 p = 0; };
        )", *src, 0);
        CHECK(!r8.error.empty()); // « = » n'est pas une syntaxe de champ
        auto r9 = tpl::run(R"(
            union U { u32 whole; u8 b[4]; };
            struct In { u8 v; if (parent.u.b[0] == 'D') u8 w; };
            struct Out { U u; padding[2]; In in; };
            Out o;
            u8 sz @ sizeof(o) - 1;
            u8 where @ addressof(o.in);
        )", *src, 0);
        CHECK(r9.error.empty());
        if (!r9.error.empty()) std::printf("   erreur ligne %d : %s\n", r9.errorLine, r9.error.c_str());
        if (r9.roots.size() == 3) {
            const auto& o = *r9.roots[0];
            CHECK(child(o, "u")->size == 4 && child(*child(o, "u"), "b")->children.size() == 4);
            CHECK(child(*child(o, "in"), "w") != nullptr);
            CHECK(o.size == 4 + 2 + 2);
            CHECK(r9.roots[1]->offset == 7 && r9.roots[2]->offset == 6);
        }
    }

    std::printf(failures ? "%d ÉCHEC(S)\n" : "OK\n", failures);
    return failures ? 1 : 0;
}
