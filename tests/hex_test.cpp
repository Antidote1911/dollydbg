// Tests de l'éditeur hexadécimal (partie sans interface) : sources, historique, recherche, inspecteur,
// sommes de contrôle, types de fichiers et modèles de données.
#include "hexcore.hpp"
#include "hexpattern.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <cstring>
#include <string>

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

int main()
{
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
