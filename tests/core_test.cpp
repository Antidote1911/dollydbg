// Test de bout en bout du cœur sur le jeu d'exemple (lancé comme processus enfant).
#include "analysis.hpp"
#include "sourcelines.hpp"
#include "assembler.hpp"
#include "debugger.hpp"
#include "delphi.hpp"
#include "speedhack.hpp"
#include "disasm.hpp"
#include "expression.hpp"
#include "functionstarts.hpp"
#include "noreturn.hpp"
#include "pointerscan.hpp"
#include "process.hpp"
#include "rustsources.hpp"
#include "scanner.hpp"
#include "script.hpp"
#include "symbols.hpp"
#include "syscalls.hpp"
#include "patcher.hpp"
#include "trainer.hpp"
#include "watcher.hpp"

#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cctype>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <thread>

using namespace cm;

static int failures = 0;
#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        if (cond)                                                                                                      \
            std::cout << "  OK   " #cond "\n";                                                                         \
        else {                                                                                                         \
            std::cout << "  ÉCHEC " #cond "  (ligne " << __LINE__ << ")\n";                                            \
            ++failures;                                                                                                \
        }                                                                                                              \
    } while (0)

static void sleepMs(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

// Tests sans processus : analyseurs de texte et format des trainers.
static void unitTests()
{
    std::cout << "== Unitaires : motifs, valeurs, expressions, trainer\n";
    StopEvent event;
    event.reason = StopReason::Signal;
    event.signal = SIGSEGV;
    CHECK(!event.hasMemoryFaultAddress());
    event.hasFaultAddress = true; // accès à l’adresse zéro
    CHECK(event.hasMemoryFaultAddress());
    event.signal = SIGFPE;
    CHECK(!event.hasMemoryFaultAddress());
    event.signal = SIGILL;
    CHECK(!event.hasMemoryFaultAddress());

    auto pat = parsePattern("48 8B ?? 05 4?");
    CHECK(pat && pat->size() == 5 && pat->bytes[0] == 0x48 && pat->mask[2] == 0x00 && pat->mask[4] == 0xF0);
    CHECK(parsePattern("488B??05") && parsePattern("488B??05")->size() == 4);
    CHECK(!parsePattern("48 8G") && !parsePattern("") && !parsePattern("48 8B0"));
    CHECK(parsePattern("4") && parsePattern("4")->bytes[0] == 0x04); // un seul chiffre = octet complété à gauche

    CHECK(encodeValue(ValueType::Byte, "255") && encodeValue(ValueType::Byte, "-128"));
    CHECK(!encodeValue(ValueType::Byte, "300") && !encodeValue(ValueType::Byte, "-129"));
    CHECK(!encodeValue(ValueType::Int16, "70000") && encodeValue(ValueType::Int16, "FFFF", true));
    CHECK(encodeValue(ValueType::Int32, "4294967295") && !encodeValue(ValueType::Int32, "4294967296"));
    CHECK(!encodeValue(ValueType::Int32, "12abc") && !encodeValue(ValueType::Float, "x"));

    std::string e;
    CHECK(evaluateAddress(nullptr, "1F00+10", &e) == 0x1F10);
    CHECK(evaluateAddress(nullptr, "#100+8", &e) == 108);
    SymbolMap syms{{"base", 0x1000}};
    CHECK(evaluateAddress(nullptr, "base+20", &e, &syms) == 0x1020);
    CHECK(evaluateAddress(nullptr, "sub_55C4341E47D0+190", &e) == 0x55C4341E4960ull); // étiquette de la marge du CPU
    CHECK(!evaluateAddress(nullptr, "sub_xyz", &e));
    CHECK(!evaluateAddress(nullptr, "", &e) && !evaluateAddress(nullptr, "[[", &e) && !evaluateAddress(nullptr, "1+", &e));
    // Noms complets démanglés (Rust, C++), comme dans le panneau Fonctions, avec ou sans guillemets.
    SymbolMap full{{"<chenille_neon::game::game>::update", 0x5000},
                   {"<alloc::vec::vec<u8> as core::clone::clone>::clone", 0x6000},
                   {"chenille_neon::main::{closure#0}", 0x7000},
                   {"std::vector<int, std::allocator<int> >::push_back(int const&)", 0x8000}};
    CHECK(evaluateAddress(nullptr, "<chenille_neon::game::Game>::update", &e, &full) == 0x5000);
    CHECK(evaluateAddress(nullptr, "<chenille_neon::game::Game>::update+10", &e, &full) == 0x5010);
    CHECK(evaluateAddress(nullptr, "\"<chenille_neon::game::Game>::update\"+10", &e, &full) == 0x5010);
    CHECK(evaluateAddress(nullptr, "<alloc::vec::Vec<u8> as core::clone::Clone>::clone", &e, &full) == 0x6000);
    CHECK(evaluateAddress(nullptr, "chenille_neon::main::{closure#0}+#2", &e, &full) == 0x7002);
    CHECK(evaluateAddress(nullptr, "std::vector<int, std::allocator<int> >::push_back(int const&)", &e, &full) == 0x8000);
    CHECK(!evaluateAddress(nullptr, "<chenille_neon::game::Game::update", &e, &full) && !e.empty());

    // Tampon d'instantané : RAM et fichier mappé se comportent pareil, le déplacement transfère la propriété.
    for (bool disk : {false, true}) {
        SnapBuf a;
        CHECK(a.allocate(3 << 20, disk) && a.size() == (3u << 20) && (!disk || a.onDisk() || SnapBuf::spillDirectory().empty()));
        for (size_t i = 0; i < a.size(); i += 4093) a.data()[i] = static_cast<uint8_t>(i * 7);
        a.shrink(1 << 20);
        SnapBuf b = std::move(a);
        bool same = b.size() == (1u << 20) && a.size() == 0 && a.data() == nullptr;
        for (size_t i = 0; i < b.size(); i += 4093) same &= b.data()[i] == static_cast<uint8_t>(i * 7);
        CHECK(same);
    }

    // Charge utile de trainer : valeurs d'énumération forgées et troncatures refusées, jamais de plantage.
    TrainerConfig tc;
    tc.processName = "jeu";
    tc.cheats.push_back({"Vie", HotKey::F1, TrainerAction::SetValue, "jeu+10", ValueType::Int32, "1", false, ""});
    const auto good = serializeTrainer(tc);
    CHECK(deserializeTrainer(good).has_value());
    for (auto [needle, bad] : {std::pair<uint8_t, uint8_t>{1, 99}, {static_cast<uint8_t>(ValueType::Int32), 200}}) {
        // l'action (1) et le type (2) suivent respectivement la touche et l'adresse
        auto data = good;
        size_t pos = needle == 1 ? good.size() - 9 - 8 - 4 - 1 - 4 - 1 - 1 - 4 - 6 - 1 : good.size() - 9 - 8 - 4 - 1 - 4 - 1 - 1;
        CHECK(data[pos] == needle);
        data[pos] = bad;
        CHECK(!deserializeTrainer(data));
    }
    bool allRejected = true;
    for (size_t n = 0; n < good.size(); ++n)
        if (deserializeTrainer(std::vector<uint8_t>(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(n)))) allRejected = false;
    CHECK(allRejected);
    {
        // Exécutable dont la taille de charge utile annoncée est énorme : pas d'allocation géante.
        const std::string path = "/tmp/cm_core_test_" + std::to_string(getpid());
        std::vector<uint8_t> f(64, 0);
        const uint64_t huge = ~0ull - 3;
        std::memcpy(f.data() + 48, &huge, 8);
        std::memcpy(f.data() + 56, "CMTRAIN1", 8);
        if (FILE* fp = std::fopen(path.c_str(), "wb")) {
            std::fwrite(f.data(), 1, f.size(), fp);
            std::fclose(fp);
        }
        CHECK(!loadEmbeddedTrainer(path));
        std::remove(path.c_str());
    }
}

static std::vector<uint8_t> fileBytes(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(f), {}};
}

static void writeFile(const std::string& path, const std::vector<uint8_t>& data)
{
    std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

// Patcher autonome : différences, format, application, restauration et refus.
static void patcherTests()
{
    std::cout << "== Unitaires : patcher autonome\n";
    const auto input = [](const std::vector<uint8_t>& d) {
        return PatchInput{d.size(), [&d](uint64_t at, uint8_t* out, size_t n) {
                              std::memcpy(out, d.data() + at, n);
                              return n;
                          }};
    };
    const std::string dir = "/tmp/cm_patcher_test_" + std::to_string(getpid());
    const std::string target = dir + "/prog";
    mkdir(dir.c_str(), 0755);
    std::vector<uint8_t> base((1 << 20) + 5000);
    for (size_t i = 0; i < base.size(); ++i) base[i] = static_cast<uint8_t>(i * 31 + (i >> 8));
    auto same = base;
    same[0] ^= 1;                                                          // premier octet
    for (size_t i = (1 << 20) - 3; i < (1 << 20) + 3; ++i) same[i] ^= 0xFF; // à cheval sur deux blocs de lecture
    auto longer = same, shorter = same;
    longer.insert(longer.end(), (1 << 20) + 10, 0xAB);
    shorter.resize(shorter.size() - 1000);
    for (const auto& after : {same, longer, shorter, std::vector<uint8_t>{}}) {
        PatcherConfig cfg;
        cfg.targetName = "prog";
        std::string err;
        CHECK(diffForPatch(input(base), input(after), cfg, &err));
        CHECK(cfg.chunks.size() == (after.empty() ? 1u : after.size() == base.size() ? 2u : 3u));
        const auto back = deserializePatcher(serializePatcher(cfg));
        CHECK(back && back->chunks.size() == cfg.chunks.size() && back->patchedCrc == cfg.patchedCrc);
        if (!back) continue;
        writeFile(target, base);
        chmod(target.c_str(), 0550); // droits gardés, même sans écriture
        std::string backup;
        CHECK(applyPatch(*back, target, false, &backup, &err) && fileBytes(target) == after);
        CHECK(backup == target + ".bak" && fileBytes(backup) == base);
        struct stat st{};
        CHECK(stat(target.c_str(), &st) == 0 && (st.st_mode & 0777) == 0550);
        CHECK(patchState(*back, target) == PatchState::Patched && !applyPatch(*back, target, false, nullptr, &err));
        CHECK(applyPatch(*back, target, true, nullptr, &err) && fileBytes(target) == base);
        std::remove(target.c_str());
        std::remove(backup.c_str());
    }
    PatcherConfig cfg;
    cfg.targetName = "prog";
    std::string err;
    CHECK(!diffForPatch(input(base), input(base), cfg, &err)); // rien à modifier
    CHECK(diffForPatch(input(base), input(same), cfg, &err));
    {
        // Autre version du fichier : intacte, et pas de sauvegarde.
        auto other = base;
        other[500] ^= 1;
        writeFile(target, other);
        CHECK(!applyPatch(cfg, target, false, nullptr, &err) && fileBytes(target) == other && access((target + ".bak").c_str(), F_OK) != 0);
        // Une sauvegarde étrangère n'est pas écrasée.
        writeFile(target, base);
        writeFile(target + ".bak", {1, 2, 3});
        std::string backup;
        CHECK(applyPatch(cfg, target, false, &backup, &err) && backup == target + ".bak2" && fileBytes(target + ".bak").size() == 3);
        for (const char* ext : {"", ".bak", ".bak2"}) std::remove((target + ext).c_str());
    }
    for (const char* bad : {"", "..", "a/b", "a\\b", "C:x"}) CHECK(!validTargetName(bad));
    cfg.chunks.resize(1);
    const auto good = serializePatcher(cfg);
    CHECK(deserializePatcher(good).has_value());
    bool rejected = true;
    for (size_t n = 0; n < good.size(); ++n)
        if (deserializePatcher({good.begin(), good.begin() + static_cast<std::ptrdiff_t>(n)})) rejected = false;
    CHECK(rejected);
    cfg.chunks[0].offset = base.size() + 1; // hors du fichier
    CHECK(!deserializePatcher(serializePatcher(cfg)));
    {
        // Un stub antérieur au format est refusé au lieu de produire un patcher muet.
        writeFile(target, std::vector<uint8_t>(64, 0));
        CHECK(!buildPatcher(target, target + ".out", cfg, &err) && access((target + ".out").c_str(), F_OK) != 0);
        std::remove(target.c_str());
    }
    CHECK(rmdir(dir.c_str()) == 0); // aucun fichier temporaire oublié
}

// Loader autonome : format, arguments, décalage dans le fichier, écriture en mémoire.
static uint8_t g_loaderBytes[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}; // .data du test

static void loaderTests()
{
    std::cout << "== Unitaires : loader autonome\n";
    LoaderConfig cfg;
    cfg.targetName = "prog.exe";
    cfg.arguments = "-a \"b c\"";
    cfg.patches.push_back({"prog.exe", 0x1234, {1, 2}, {3, 4}});
    cfg.patches.push_back({"lib.dll", 0x10, {5}, {6}});
    const auto good = serializeLoader(cfg);
    const auto back = deserializeLoader(good);
    CHECK(back && back->targetName == cfg.targetName && back->arguments == cfg.arguments && back->patches.size() == 2 &&
          back->patches[1].module == "lib.dll" && back->patches[0].after == std::vector<uint8_t>({3, 4}));
    bool rejected = true;
    for (size_t n = 0; n < good.size(); ++n)
        if (deserializeLoader({good.begin(), good.begin() + static_cast<std::ptrdiff_t>(n)})) rejected = false;
    CHECK(rejected);
    auto bad = cfg;
    bad.patches[0].after.push_back(9); // longueurs différentes
    CHECK(!deserializeLoader(serializeLoader(bad)));
    CHECK(!deserializePatcher(good)); // pas un patcher
    CHECK(splitArguments(" -a  \"b c\" d\"e f\" \"\" ") == std::vector<std::string>({"-a", "b c", "de f", ""}));

    Process self;
    CHECK(self.open(static_cast<uint32_t>(getpid())));
    // Code de ce programme : mêmes octets en mémoire et dans le fichier au décalage calculé.
    const auto code = reinterpret_cast<uint64_t>(&loaderTests);
    const auto m = self.moduleAt(code);
    CHECK(m.has_value());
    if (!m) return;
    const auto at = imageFileOffset(m->path, code - m->base);
    CHECK(at.has_value());
    if (at) {
        std::vector<uint8_t> mem(32), disk(32);
        std::ifstream f(m->path, std::ios::binary);
        f.seekg(static_cast<std::streamoff>(*at));
        f.read(reinterpret_cast<char*>(disk.data()), 32);
        CHECK(self.readExact(code, mem.data(), 32) && mem == disk);
    }
    {
        // Fichier projeté deux fois, de part et d'autre d'un autre fichier (Wine et ses .nls) : le second
        // fichier reste un module à part, pas englobé dans le premier. Un fichier de données projeté
        // (ld.so.cache du chargeur, locale-archive) n'est pas un module.
        const std::string a = "/tmp/cm_twice_a_" + std::to_string(getpid()), b = "/tmp/cm_twice_b_" + std::to_string(getpid()),
                          c = "/tmp/cm_data_c_" + std::to_string(getpid());
        const long page = ::sysconf(_SC_PAGESIZE);
        for (const auto& path : {a, b, c}) {
            std::ofstream f(path, std::ios::binary);
            const std::string magic = path == c ? "data" : "\x7f" "ELF";
            f << magic << std::string(static_cast<size_t>(page) - magic.size(), 'x');
        }
        const int fa = ::open(a.c_str(), O_RDONLY), fb = ::open(b.c_str(), O_RDONLY), fc = ::open(c.c_str(), O_RDONLY);
        auto* area = static_cast<char*>(::mmap(nullptr, static_cast<size_t>(page) * 7, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        CHECK(fa >= 0 && fb >= 0 && fc >= 0 && area != MAP_FAILED);
        if (fa >= 0 && fb >= 0 && fc >= 0 && area != MAP_FAILED) {
            ::mmap(area, static_cast<size_t>(page), PROT_READ, MAP_PRIVATE | MAP_FIXED, fa, 0);
            ::mmap(area + page * 2, static_cast<size_t>(page), PROT_READ, MAP_PRIVATE | MAP_FIXED, fb, 0);
            ::mmap(area + page * 4, static_cast<size_t>(page), PROT_READ, MAP_PRIVATE | MAP_FIXED, fa, 0);
            ::mmap(area + page * 6, static_cast<size_t>(page), PROT_READ, MAP_PRIVATE | MAP_FIXED, fc, 0);
            self.modules(true);
            const auto mb = self.moduleAt(reinterpret_cast<uint64_t>(area + page * 2));
            CHECK(mb && mb->path == b);
            const auto ma = self.moduleAt(reinterpret_cast<uint64_t>(area));
            CHECK(ma && ma->path == a && ma->size == static_cast<uint64_t>(page));
            const auto mc = self.moduleAt(reinterpret_cast<uint64_t>(area + page * 6));
            CHECK(!mc || mc->path != c);
            ::munmap(area, static_cast<size_t>(page) * 7);
        }
        for (int fd : {fa, fb, fc})
            if (fd >= 0) ::close(fd);
        for (const auto& path : {a, b, c}) std::remove(path.c_str());
    }
    // Données initialisées, puis écriture par le loader (module repéré par son nom).
    const auto data = reinterpret_cast<uint64_t>(g_loaderBytes);
    const auto dm = self.moduleAt(data);
    CHECK(dm && dm->name == m->name);
    if (!dm) return;
    const auto dataAt = imageFileOffset(dm->path, data - dm->base);
    CHECK(dataAt.has_value());
    LoaderConfig run;
    run.targetName = "x";
    run.patches.push_back({dm->name, data - dm->base, {0x11, 0x22, 0x33}, {0xAA, 0xBB, 0xCC}});
    run.patches.push_back({dm->name, data - dm->base + 4, {0x00}, {0x01}}); // autre version : refusé
    run.patches.push_back({"absent.so", 0, {1}, {2}});                       // module pas (encore) chargé
    std::vector<LoaderPatchState> state;
    applyLoaderPatches(self, run, state);
    CHECK(state.size() == 3 && state[0] == LoaderPatchState::Applied && state[1] == LoaderPatchState::Different &&
          state[2] == LoaderPatchState::Waiting);
    CHECK(g_loaderBytes[0] == 0xAA && g_loaderBytes[2] == 0xCC && g_loaderBytes[3] == 0x44 && g_loaderBytes[4] == 0x55);
    state.assign(3, LoaderPatchState::Waiting);
    applyLoaderPatches(self, run, state); // déjà patché : reconnu sans réécrire
    CHECK(state[0] == LoaderPatchState::Applied);
}

// Signe des entiers et raccourcis avec modificateurs.
static void signAndHotkeyTests()
{
    std::cout << "== Unitaires : signe des entiers, modificateurs des raccourcis\n";
    const uint8_t ff[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    CHECK(formatValue(ValueType::Byte, ff, 1) == "255" && formatValue(ValueType::Byte, ff, 1, false, Sign::Signed) == "-1");
    CHECK(formatValue(ValueType::Int16, ff, 2) == "-1" && formatValue(ValueType::Int16, ff, 2, false, Sign::Unsigned) == "65535");
    CHECK(formatValue(ValueType::Int32, ff, 4) == "-1" && formatValue(ValueType::Int32, ff, 4, false, Sign::Unsigned) == "4294967295");
    CHECK(formatValue(ValueType::Int64, ff, 8) == "-1" &&
          formatValue(ValueType::Int64, ff, 8, false, Sign::Unsigned) == "18446744073709551615");
    CHECK(formatValue(ValueType::Int32, ff, 4, true, Sign::Unsigned) == "FFFFFFFF");
    CHECK(makeSign(ValueType::Byte, false) == Sign::Default && makeSign(ValueType::Byte, true) == Sign::Signed &&
          makeSign(ValueType::Int32, true) == Sign::Default && makeSign(ValueType::Int32, false) == Sign::Unsigned);
    CHECK(intInRange(ValueType::Byte, 255, false) && !intInRange(ValueType::Byte, 255, true) &&
          intInRange(ValueType::Byte, -128, true) && !intInRange(ValueType::Byte, -1, false));

    // Scan de notre propre mémoire : quatre cases dont une négative et une au-delà de 2^31.
    static volatile int32_t cells[4] = {-5, 5, static_cast<int32_t>(3000000000u), 100};
    Process self;
    CHECK(self.open(static_cast<uint32_t>(getpid())));
    auto count = [&](ScanType scan, Sign sign, const char* v1, const char* v2 = "", bool hex = false,
                     bool invert = false) -> long {
        Scanner sc(self);
        ScanParams p;
        p.invert = invert;
        p.type = ValueType::Int32;
        p.scan = scan;
        p.sign = sign;
        p.hex = hex;
        p.value1 = v1;
        p.value2 = v2;
        p.start = reinterpret_cast<uint64_t>(&cells[0]);
        p.end = p.start + sizeof(cells);
        p.writable = -1;
        std::string err;
        return sc.firstScan(p, &err) ? static_cast<long>(sc.count()) : -1;
    };
    CHECK(count(ScanType::Greater, Sign::Default, "0") == 2);           // 5 et 100
    CHECK(count(ScanType::Greater, Sign::Unsigned, "0") == 4);          // -5 se lit 4294967291
    CHECK(count(ScanType::Greater, Sign::Unsigned, "2000000000") == 2); // 3000000000 et 4294967291
    CHECK(count(ScanType::Less, Sign::Signed, "0") == 2);               // -5 et la case > 2^31, négative une fois signée
    CHECK(count(ScanType::Less, Sign::Unsigned, "6") == 1);
    CHECK(count(ScanType::Between, Sign::Unsigned, "2999999999", "3000000001") == 1);
    CHECK(count(ScanType::Greater, Sign::Signed, "3000000000") == -1);  // borne hors du type signé : refusée
    CHECK(count(ScanType::Less, Sign::Unsigned, "-1") == -1);
    CHECK(count(ScanType::Exact, Sign::Signed, "3000000000") == 1);     // la valeur exacte reste un motif de bits
    CHECK(count(ScanType::Exact, Sign::Unsigned, "-5") == 1);
    CHECK(count(ScanType::Greater, Sign::Signed, "FFFFFFF0", "", true) == 3); // hexa : FFFFFFF0 = -16
    CHECK(count(ScanType::Exact, Sign::Default, "100", "", false, true) == 3);        // « Pas » : tout sauf 100
    CHECK(count(ScanType::Between, Sign::Default, "0", "10", false, true) == 3);      // hors de [0, 10]

    const HotKey ctrlF1 = makeHotkey(HotKey::F1, kHotkeyCtrl);
    CHECK(hotkeyBase(ctrlF1) == HotKey::F1 && hotkeyMods(ctrlF1) == kHotkeyCtrl && ctrlF1 != HotKey::F1);
    CHECK(hotkeyName(ctrlF1) == "Ctrl+F1" && hotkeyName(HotKey::F1) == "F1");
    CHECK(hotkeyName(makeHotkey(HotKey::KeyA, kHotkeyCtrl | kHotkeyAlt | kHotkeyShift)) == "Ctrl+Alt+Maj+A");
    CHECK(makeHotkey(HotKey::None, kHotkeyCtrl) == HotKey::None);
    CHECK(hotkeyValid(ctrlF1) && hotkeyValid(HotKey::None) && !hotkeyValid(static_cast<HotKey>(kHotkeyCtrl)) &&
          !hotkeyValid(static_cast<HotKey>(13)) && !hotkeyValid(static_cast<HotKey>(0x801)));
    TrainerConfig tc;
    tc.processName = "jeu";
    tc.cheats.push_back({"Or", makeHotkey(HotKey::KeyA, kHotkeyAlt | kHotkeyShift), TrainerAction::AddValue, "jeu+10",
                         ValueType::Int32, "1000", true, "", Sign::Unsigned});
    auto back = deserializeTrainer(serializeTrainer(tc));
    CHECK(back && back->cheats.size() == 1 && back->cheats[0].key == tc.cheats[0].key && back->cheats[0].hex &&
          back->cheats[0].sign == Sign::Unsigned);
}

// Mini-assembleur : octets attendus (vérifiés avec GNU as) et relecture par Capstone.
static void assemblerTests()
{
    std::cout << "== Unitaires : assembleur\n";
    auto bytes = [](const char* text, uint64_t at = 0x401000, bool is64 = true) {
        auto b = assemble(text, at, is64);
        return b ? toHex(b->data(), b->size()) : std::string("ERREUR");
    };
    CHECK(bytes("sub eax, 0") == "83 E8 00");
    CHECK(bytes("mov dword ptr [r13 + 0x190], eax") == "41 89 85 90 01 00 00");
    CHECK(bytes("inc dword ptr [r14 + 0x190]") == "41 FF 86 90 01 00 00");
    CHECK(bytes("mov dword ptr [r14 + 0x190], #99") == "41 C7 86 90 01 00 00 63 00 00 00");
    CHECK(bytes("sub eax, 10") == "83 E8 10"); // hexadécimal par défaut, comme les scripts
    CHECK(bytes("mov eax, dword ptr [rip - 0x132bb4]") == "8B 05 4C D4 EC FF");
    CHECK(bytes("mov eax, dword ptr [r12]") == "41 8B 04 24");
    CHECK(bytes("mov eax, dword ptr [rbp]") == "8B 45 00");
    CHECK(bytes("lea r10, [r11 + r12*8 - 0x80]") == "4F 8D 54 E3 80");
    CHECK(bytes("mov rax, 0x123456789") == "48 B8 89 67 45 23 01 00 00 00");
    CHECK(bytes("movss dword ptr [rsp + 0x10], xmm0") == "F3 0F 11 44 24 10");
    CHECK(bytes("cvttsd2si rax, xmm1") == "F2 48 0F 2C C1");
    CHECK(bytes("movzx eax, byte ptr [r13 + 0x1fe]") == "41 0F B6 85 FE 01 00 00");
    CHECK(bytes("mov rax, qword ptr fs:[0x28]") == "64 48 8B 04 25 28 00 00 00");
    CHECK(bytes("sub eax, 0; nop") == "83 E8 00 90");
    // Sauts : cibles absolues, forme courte quand elle suffit.
    CHECK(bytes("jmp 0x401010") == "EB 0E");
    CHECK(bytes("jbe 0x404000") == "0F 86 FA 2F 00 00");
    CHECK(bytes("call 0x401500") == "E8 FB 04 00 00");
    CHECK(bytes("inc eax", 0x401000, false) == "40");
    // Erreurs : taille ambiguë, tailles incohérentes, registre 64 bits en mode 32 bits, inconnu.
    std::string err;
    CHECK(!assemble("mov [rax], 5", 0, true, &err) && !err.empty());
    CHECK(!assemble("add eax, rbx", 0, true) && !assemble("mov rax, 1", 0, false) && !assemble("foo eax", 0, true));
    CHECK(!assemble("mov ah, sil", 0, true) && !assemble("mov al, 300", 0, true) && !assemble("", 0, true));
    // Symboles : forme longue fixe (rel32, imm32, movabs) et [symbole] relatif à rip.
    AsmResolver syms = [](std::string_view n) -> std::optional<uint64_t> {
        if (n == "ret_here") return 0x401010;
        if (n == "data") return 0x402000;
        if (n == "\"jeu-x\"") return 0x400000;
        return std::nullopt;
    };
    auto sbytes = [&](const char* text) {
        auto b = assemble(text, 0x401000, true, nullptr, syms);
        return b ? toHex(b->data(), b->size()) : std::string("ERREUR");
    };
    CHECK(sbytes("jmp ret_here") == "E9 0B 00 00 00");
    CHECK(sbytes("je ret_here") == "0F 84 0A 00 00 00");
    CHECK(sbytes("mov eax, dword ptr [data]") == "8B 05 FA 0F 00 00");
    CHECK(sbytes("mov dword ptr [data], #5") == "C7 05 F6 0F 00 00 05 00 00 00");
    CHECK(sbytes("mov rax, data") == "48 B8 00 20 40 00 00 00 00 00");
    CHECK(sbytes("lea rcx, [\"jeu-x\"+2000]") == "48 8D 0D F9 0F 00 00");
    CHECK(sbytes("jmp inconnu") == "ERREUR");
    CHECK(demangle("_RNvMs1_NtCsj3DLSP6s0Ao_13chenille_neon4gameNtB5_4Game6update") ==
          "<chenille_neon::game::Game>::update");
    CHECK(shortSymbolName("<chenille_neon::game::Game>::update") == "Game::update");
    CHECK(demangle("_ZN4core3ptr13drop_in_place17h0123456789abcdefE") == "core::ptr::drop_in_place");
    // Noms MSVC (produits par clang en cible *-windows-msvc, vérifiés avec llvm-undname).
    CHECK(demangle("?move@Entity@game@@QEAAXUVec@detail@2@PEAU342@AEBU342@@Z") ==
          "game::Entity::move(game::detail::Vec, game::detail::Vec*, game::detail::Vec const&)");
    CHECK(demangle("??0Entity@game@@QAE@HPBD@Z") == "game::Entity::Entity(int, char const*)");
    CHECK(demangle("??1Entity@game@@UEAA@XZ") == "game::Entity::~Entity()");
    CHECK(demangle("?at@?$Arr@PEAUEntity@game@@$01@game@@QEAAAEAPEAUEntity@2@H@Z") == "game::Arr<game::Entity*,2>::at(int)");
    CHECK(demangle("??$conv@H@?$Arr@N$03@game@@QEAAHH@Z") == "game::Arr<double,4>::conv<int>(int)");
    CHECK(demangle("?fnptr@game@@YAXP6AHHN@ZP6AXXZ@Z") == "game::fnptr(int (*)(int, double), void (*)())");
    CHECK(demangle("?arrays@game@@YAXAEAY03HPEAY121H@Z") == "game::arrays(int (&)[4], int (*)[3][2])");
    CHECK(demangle("?create@Entity@game@@SAPEAU12@HZZ") == "game::Entity::create(int, ...)");
    CHECK(demangle("?hidden@?A0xF7A48BEA@game@@YAHH@Z") == "game::`anonymous namespace'::hidden(int)");
    CHECK(demangle("?cvp@game@@YASEBQEAHPEBQEDH@Z") == "game::cvp(int const volatile* const*)");
    CHECK(demangle("?g_vecs@game@@3PAUVec@detail@1@A") == "game::g_vecs");
    CHECK(demangle("??_7Entity@game@@6B@") == "game::Entity::`vftable'");
    CHECK(demangle("??_R0?AUEntity@game@@@8") == "game::Entity `RTTI Type Descriptor'");
    CHECK(shortSymbolName(demangle("??REntity@game@@QEBAHH@Z")) == "Entity::operator()");
    CHECK(shortSymbolName(demangle("??MOp@game@@QEBA_NAEBU01@@Z")) == "Op::operator<");
    CHECK(shortSymbolName(demangle("?update@Entity@game@@UEAAXM@Z")) == "Entity::update");
    CHECK(demangle("_stdfn@8") == "stdfn" && demangle("@fastfn@8") == "fastfn");
    CHECK(demangle("__real@4000000000000000") == "__real@4000000000000000");
    CHECK(demangle("?bad@@YAX") == "?bad@@YAX" && demangle("?dtor$2@?0?main@4HA") == "?dtor$2@?0?main@4HA");
    CHECK(parseHexBytes("83 E8 00") == parseHexBytes("83e800") && parseHexBytes("0x83,0xE8,0")->size() == 3);
    CHECK(!parseHexBytes("zz") && !parseHexBytes("123") && !parseHexBytes(""));
    if (disassemblerAvailable())
        for (const char* text : {"sub eax, 1", "cmovb eax, ecx", "imul rax, rdx, 0x1000", "ucomiss xmm0, xmm3",
                                 "mov byte ptr [r13 + 0x201], 5", "shr rdx, cl", "push r12"}) {
            auto b = assemble(text, 0x1000, true);
            auto ins = b ? disassemble(b->data(), b->size(), 0x1000, true, 2) : std::vector<Instruction>{};
            CHECK(ins.size() == 1 && ins[0].text() == text);
        }
    // decodeFast : longueur et nature, sans texte (balayage ROP des greffons).
    if (disassemblerAvailable()) {
        auto f = [](std::initializer_list<uint8_t> b) {
            std::vector<uint8_t> v(b);
            return decodeFast(v.data(), v.size(), true);
        };
        CHECK(f({0xC3}).length == 1 && f({0xC3}).ret && f({0xC3}).controlFlow);
        CHECK(f({0xC2, 0x08, 0x00}).length == 3 && f({0xC2, 0x08, 0x00}).ret); // ret 8
        CHECK(f({0x5F}).length == 1 && !f({0x5F}).controlFlow && !f({0x5F}).ret); // pop rdi
        CHECK(f({0xFF, 0xE0}).length == 2 && f({0xFF, 0xE0}).controlFlow && !f({0xFF, 0xE0}).ret); // jmp rax
        CHECK(f({0x0F, 0x05}).length == 2 && f({0x0F, 0x05}).syscall && f({0x0F, 0x05}).controlFlow); // syscall
    }
}

// RTTI Delphi : image PE synthétique avec deux classes (TObject et TFoo), pour chaque disposition de l'en-tête de VMT.
static void delphiTests()
{
    std::cout << "== Unitaires : RTTI Delphi\n";
    auto build = [](unsigned ps, unsigned slots) {
        PeImageView v;
        v.base = 0x400000;
        v.pointerSize = ps;
        v.bytes.assign(0x2000, 0);
        v.code = {{v.base + 0x1000, v.base + 0x2000}};
        auto put = [&](uint64_t off, uint64_t value, unsigned n) {
            for (unsigned i = 0; i < n; ++i) v.bytes[off + i] = static_cast<uint8_t>(value >> (8 * i));
        };
        auto ptr = [&](uint64_t off, uint64_t va) { put(off, va, ps); };
        auto sstr = [&](uint64_t off, const std::string& s) {
            v.bytes[off] = static_cast<uint8_t>(s.size());
            std::memcpy(v.bytes.data() + off + 1, s.data(), s.size());
        };
        const uint64_t B = v.base, tobj = 0x300, tfoo = 0x700, hdr = uint64_t(slots) * ps;
        auto field = [&](uint64_t vmt, unsigned k) { return vmt - hdr + uint64_t(k) * ps; };
        sstr(0x900, "TObject");
        sstr(0x910, "TFoo");
        ptr(0x920, B + tobj); // variable de classe : vmtParent pointe dessus
        for (uint64_t vmt : {tobj, tfoo}) {
            ptr(field(vmt, 0), B + vmt);                                // vmtSelfPtr
            ptr(field(vmt, 8), B + (vmt == tobj ? 0x900 : 0x910));      // vmtClassName
            put(field(vmt, 9), vmt == tobj ? 2 * ps : 32, 4);           // vmtInstanceSize
            for (uint64_t off = field(vmt, 11); off < vmt; off += ps)   // virtuelles système : héritées
                ptr(off, B + 0x1000 + (off - field(vmt, 11)) * 2);
        }
        ptr(field(tfoo, 10), B + 0x920);       // vmtParent
        ptr(tfoo - ps, B + 0x1800);            // dernière virtuelle système redéfinie (Destroy ou CPP_ABI_3)
        ptr(tfoo, B + 0x1900);                 // première virtuelle de TFoo
        // Table des méthodes : une entrée publiée (Load), puis une étendue (Save) depuis Delphi 2010.
        ptr(field(tfoo, 6), B + 0xA00);
        put(0xA00, 1, 2);
        put(0xA02, 2 + ps + 5, 2);
        ptr(0xA04, B + 0x1A00);
        sstr(0xA04 + ps, "Load");
        const uint64_t ex = 0xA04 + ps + 5;
        put(ex, 1, 2);
        ptr(ex + 2, B + 0xA80);
        put(0xA80, 2 + ps + 5, 2);
        ptr(0xA82, B + 0x1B00);
        sstr(0xA82 + ps, "Save");
        // Méthodes dynamiques : WM_CLOSE (0x0010).
        ptr(field(tfoo, 7), B + 0xB00);
        put(0xB00, 1, 2);
        put(0xB02, 0x10, 2);
        ptr(0xB04, B + 0x1C00);
        // TTypeInfo de TFoo : tkClass, nom, ClassType, ParentInfo, PropCount, UnitName.
        ptr(field(tfoo, 4), B + 0xC00);
        v.bytes[0xC00] = 7;
        sstr(0xC01, "TFoo");
        sstr(0xC06 + 2 * ps + 2, "UnitFoo");
        return v;
    };
    for (auto [ps, slots] : {std::pair{8u, 25u}, std::pair{4u, 22u}, std::pair{4u, 19u}}) {
        std::cout << "  -- " << ps * 8 << " bits, en-tête de " << slots << " pointeurs\n";
        const auto d = delphiRtti(build(ps, slots));
        CHECK(d && d->pointerSize == ps && d->headerSlots == slots && d->classes.size() == 2);
        if (!d || d->classes.size() != 2) continue;
        const auto& obj = d->classes[0];
        const auto& foo = d->classes[1];
        CHECK(obj.name == "TObject" && obj.parentVmt == 0 && obj.instanceSize == int32_t(2 * ps));
        CHECK(foo.name == "TFoo" && foo.parentVmt == obj.vmt && foo.unit == "UnitFoo" && foo.instanceSize == 32);
        std::map<uint64_t, std::string> names;
        for (const auto& f : d->functions) names[f.address - 0x400000] = f.name;
        const std::string last = slots == 25 ? "CPP_ABI_3" : "Destroy";
        CHECK(names[0x1800] == "TFoo." + last);
        CHECK(names[0x1000] == (slots == 19 ? "TObject.SafeCallException" : "TObject.Equals")); // hérité : nom du parent
        CHECK(names[0x1900] == "TFoo.virt_0x0");
        CHECK(names[0x1A00] == "TFoo.Load");
        CHECK(names[0x1C00] == "TFoo.msg_0x0010");
        if (slots >= 22) CHECK(names[0x1B00] == "TFoo.Save");
        else CHECK(!names.count(0x1B00)); // pas de RTTI étendue avant Delphi 2010
    }
    // Sans TObject : pas un module Delphi (aucun faux positif sur une VMT isolée).
    auto v = build(8, 25);
    v.bytes[0x901] = 'X';
    CHECK(!delphiRtti(v));
}

int main(int argc, char** argv)
{
    std::cout << std::unitbuf; // un test interrompu montre où il en était
    setenv("DOLLYDBG_TMPDIR", "/var/tmp", 0); // ne pas écrire dans ~/.cache pendant les tests
    unitTests();
    patcherTests();
    loaderTests();
    assemblerTests();
    signAndHotkeyTests();
    delphiTests();
    if (argc < 2) {
        std::cerr << "usage: core_test <testgame>\n";
        return 2;
    }
    int pipefd[2];
    if (pipe(pipefd) != 0) return 2;
    pid_t child = fork();
    if (child == 0) {
        dup2(pipefd[1], 1);
        close(pipefd[0]);
        execl(argv[1], argv[1], "--fast", nullptr);
        _exit(127);
    }
    close(pipefd[1]);
    FILE* out = fdopen(pipefd[0], "r");
    char line[256];
    uint64_t healthAddr = 0;
    while (fgets(line, sizeof(line), out)) {
        if (auto* p = std::strstr(line, "adresse vie : ")) {
            healthAddr = std::strtoull(p + 14, nullptr, 16);
            break;
        }
    }
    // Vide la sortie du jeu en tâche de fond.
    std::thread drain([out] {
        char b[256];
        while (fgets(b, sizeof(b), out)) {}
    });
    drain.detach();

    std::cout << "== Processus\n";
    Process proc;
    CHECK(healthAddr != 0);
    CHECK(proc.open(static_cast<uint32_t>(child)));
    CHECK(proc.is64Bit());
    auto mod = proc.findModule("testgame");
    CHECK(mod.has_value());

    std::cout << "== Scan exact (vie, int32)\n";
    Scanner sc(proc);
    ScanParams p;
    p.type = ValueType::Int32;
    auto readHealth = [&] { return proc.readValue<int32_t>(healthAddr).value_or(-1); };
    p.value1 = std::to_string(readHealth());
    std::string err;
    CHECK(sc.firstScan(p, &err));
    std::cout << "     premier scan : " << sc.count() << " résultats\n";
    for (int i = 0; i < 15 && sc.count() > 1; ++i) {
        int before = readHealth();
        for (int tries = 0; readHealth() == before && tries < 250; ++tries) sleepMs(20); // 5 s au plus
        p.value1 = std::to_string(readHealth());
        sc.nextScan(p, &err);
        std::cout << "     scan suivant (" << p.value1 << ") : " << sc.count() << " résultats\n";
    }
    auto res = sc.results(0, 10);
    bool found = false;
    for (auto& h : res) found |= h.address == healthAddr;
    CHECK(found);
    CHECK(sc.canUndo());

    std::cout << "== Valeur inconnue + augmenté (mana, float)\n";
    Scanner sf(proc);
    ScanParams pf;
    pf.type = ValueType::Float;
    pf.scan = ScanType::Unknown;
    CHECK(sf.firstScan(pf, &err));
    std::cout << "     inconnu : " << sf.count() << " candidats\n";
    for (int i = 0; i < 6; ++i) {
        sleepMs(130);
        float m = proc.readValue<float>(healthAddr + 4).value_or(0);
        pf.scan = (m > 1.0f) ? ScanType::Increased : ScanType::Changed;
        sf.nextScan(pf, &err);
        pf.scan = ScanType::Unchanged;
        sf.nextScan(pf, &err);
        std::cout << "     après itération " << i << " : " << sf.count() << "\n";
    }
    found = false;
    for (auto& h : sf.results(0, 1000)) found |= h.address == healthAddr + 4;
    CHECK(found);

    std::cout << "== Valeur inconnue avec instantané sur disque\n";
    if (SnapBuf::spillDirectory().empty()) {
        std::cout << "  SAUTÉ : aucun dossier temporaire sur disque (" << "DOLLYDBG_TMPDIR" << ")\n";
    } else {
        Scanner sd(proc);
        ScanParams pd;
        pd.type = ValueType::Float;
        pd.scan = ScanType::Unknown;
        pd.diskThreshold = 0; // force les fichiers mappés
        CHECK(sd.firstScan(pd, &err));
        CHECK(sd.count() > 0 && sd.snapshotBytes() > 0 && sd.snapshotBytesOnDisk() == sd.snapshotBytes());
        const size_t all = sd.count();
        sleepMs(200);
        pd.scan = ScanType::Changed;
        CHECK(sd.nextScan(pd, &err) && sd.count() > 0 && sd.count() < all);
        found = false;
        for (auto& h : sd.results(0, 100000)) found |= h.address == healthAddr + 4;
        CHECK(found);
        CHECK(sd.undo() && sd.count() == all && sd.snapshotBytesOnDisk() > 0);
        pd.diskThreshold = ~0ull; // et le même scan entièrement en RAM
        pd.scan = ScanType::Unknown;
        CHECK(sd.firstScan(pd, &err) && sd.snapshotBytesOnDisk() == 0 && sd.snapshotBytes() > 0);
    }

    std::cout << "== Texte et AOB\n";
    Scanner ss(proc);
    ScanParams ps;
    ps.type = ValueType::String;
    ps.value1 = "heros";
    ps.caseSensitive = false;
    CHECK(ss.firstScan(ps, &err));
    found = false;
    for (auto& h : ss.results(0, 100)) found |= h.address == healthAddr - 16;
    CHECK(found);

    std::cout << "== Scan de pointeurs\n";
    PointerScanner pscan;
    PointerScanParams pp;
    pp.target = healthAddr;
    pp.maxLevel = 3;
    pp.maxOffset = 0x100;
    auto paths = pscan.scan(proc, pp, &err);
    std::cout << "     " << paths.size() << " chemins, carte de " << pscan.mapSize << " pointeurs\n";
    CHECK(!paths.empty());
    bool good = false;
    for (auto& path : paths) {
        if (path.module.find("testgame") == std::string::npos) continue;
        auto a = PointerScanner::resolve(proc, path);
        auto e = evaluateAddress(&proc, path.toExpression(), &err);
        if (a && *a == healthAddr && e && *e == healthAddr) {
            std::cout << "     " << path.toString() << "   =>   " << path.toExpression() << "\n";
            good = true;
            break;
        }
    }
    CHECK(good);

    if (disassemblerAvailable()) {
        std::cout << "== Trace : suivi de données\n";
        // Trace fabriquée : une valeur lue en mémoire, mêlée à une constante, rangée sur la pile, relue et comparée.
        struct Step {
            std::vector<uint8_t> bytes;
            uint64_t mem;
            uint8_t size;
            bool write;
        };
        const std::vector<Step> steps = {
            {{0x8b, 0x03}, 0x1000, 4, false},             // 0 mov eax, [rbx]
            {{0xb9, 0x05, 0x00, 0x00, 0x00}, 0, 0, false}, // 1 mov ecx, 5
            {{0x01, 0xc8}, 0, 0, false},                   // 2 add eax, ecx
            {{0x89, 0x44, 0x24, 0x08}, 0x2008, 4, true},   // 3 mov [rsp+8], eax
            {{0x31, 0xc0}, 0, 0, false},                   // 4 xor eax, eax
            {{0x8b, 0x54, 0x24, 0x08}, 0x2008, 4, false},  // 5 mov edx, [rsp+8]
            {{0x83, 0xfa, 0x07}, 0, 0, false},             // 6 cmp edx, 7
            {{0x75, 0x00}, 0, 0, false},                   // 7 jne
            {{0x89, 0xc6}, 0, 0, false},                   // 8 mov esi, eax
            {{0x88, 0xd8}, 0, 0, false},                   // 9 mov al, bl
            {{0x89, 0xc7}, 0, 0, false},                   // 10 mov edi, eax
        };
        std::vector<TraceEntry> tlog;
        uint64_t at = 0x400000;
        for (const Step& st : steps) {
            TraceEntry e;
            e.address = at;
            e.threadId = 1;
            e.length = static_cast<uint8_t>(st.bytes.size());
            std::copy(st.bytes.begin(), st.bytes.end(), e.bytes.begin());
            e.memAddress = st.mem;
            e.memSize = st.size;
            e.memWrite = st.write;
            at += st.bytes.size();
            tlog.push_back(e);
        }
        using Slice = std::vector<size_t>;
        // Vers l'avant : xor eax, eax coupe la dépendance ; la comparaison et le saut en dépendent.
        CHECK(traceSlice(tlog, 0, true) == (Slice{0, 2, 3, 5, 6, 7}));
        // Même suivi à partir des octets de mémoire lus.
        CHECK(traceSlice(tlog, 0, true, false, 0x1000, 4) == (Slice{0, 2, 3, 5, 6, 7}));
        // Vers l'arrière depuis la comparaison : la constante en fait partie, pas rbx (simple adresse).
        CHECK(traceSlice(tlog, 6, true, true, 0, 0, false) == (Slice{0, 1, 2, 3, 5, 6}));
        // Écriture partielle (mov al, bl) : le reste d'eax garde sa dépendance.
        CHECK(traceSlice(tlog, 2, true) == (Slice{2, 3, 5, 6, 7}));
        std::vector<TraceEntry> partial(tlog.begin(), tlog.begin() + 3);
        partial.push_back(tlog[9]);
        partial.push_back(tlog[10]);
        CHECK(traceSlice(partial, 0, true) == (Slice{0, 2, 4}));
        std::cout << "     avant : " << traceSlice(tlog, 0, true).size() << " instructions sur " << tlog.size() << "\n";
        // Second accès mémoire : source de movs, pile de push [mem].
        auto entry = [](std::vector<uint8_t> b, uint64_t addr, uint64_t mem, uint8_t size, bool write, uint64_t mem2 = 0, uint8_t size2 = 0,
                        bool write2 = false) {
            TraceEntry e;
            e.address = addr;
            e.threadId = 1;
            e.length = static_cast<uint8_t>(b.size());
            std::copy(b.begin(), b.end(), e.bytes.begin());
            e.memAddress = mem, e.memSize = size, e.memWrite = write;
            e.mem2Address = mem2, e.mem2Size = size2, e.mem2Write = write2;
            return e;
        };
        const std::vector<TraceEntry> movs = {
            entry({0x89, 0x03}, 0x400000, 0x3000, 4, true),                // 0 mov [rbx], eax
            entry({0xA5}, 0x400002, 0x4000, 4, true, 0x3000, 4, false),    // 1 movsd [rdi], [rsi]
            entry({0x8B, 0x11}, 0x400003, 0x4000, 4, false),               // 2 mov edx, [rcx]
            entry({0x83, 0xFA, 0x07}, 0x400005, 0, 0, false),              // 3 cmp edx, 7
        };
        CHECK(traceSlice(movs, 0, true) == (Slice{0, 1, 2, 3}));
        CHECK(traceSlice(movs, 3, true, true) == (Slice{0, 1, 2, 3}));
        const std::vector<TraceEntry> push = {
            entry({0x48, 0x89, 0x03}, 0x400000, 0x5000, 8, true),          // 0 mov [rbx], rax
            entry({0xFF, 0x30}, 0x400003, 0x5000, 8, false, 0x7FF8, 8, true), // 1 push qword ptr [rax]
            entry({0x5A}, 0x400005, 0x7FF8, 8, false),                     // 2 pop rdx
            entry({0x48, 0x83, 0xFA, 0x07}, 0x400006, 0, 0, false),        // 3 cmp rdx, 7
        };
        CHECK(traceSlice(push, 0, true) == (Slice{0, 1, 2, 3}));
        CHECK(traceSlice(push, 3, true, true) == (Slice{0, 1, 2, 3}));
        {
            Process none;
            CpuRegisters r;
            r.rip = 0x401000, r.rdi = 0x1234567807, r.rcx = 0x1FF;
            CHECK(formatLogMessage(none, "a={address} t={thread} n={hits} rip={rip} edi={edi:d} cl={rcx:1} {rcx+1} {rcx:2d} x={nimporte}", 0x401000, 7, 3, r) ==
                  "a=401000 t=7 n=3 rip=401000 edi=878082055 cl=FF 200 511 x={nimporte?}");
            CHECK(formatLogMessage(none, "sans accolade {", 0, 1, 1, r) == "sans accolade {");
        }
        // read(0, buf, 16) : le noyau écrit les octets reçus (rax de l'entrée suivante), lus ensuite.
        std::vector<TraceEntry> sys = {
            entry({0x0F, 0x05}, 0x400000, 0, 0, false),                    // 0 syscall (read)
            entry({0x8B, 0x11}, 0x400002, 0x6002, 4, false),               // 1 mov edx, [rcx]
            entry({0x83, 0xFA, 0x07}, 0x400004, 0, 0, false),              // 2 cmp edx, 7
            entry({0x8B, 0x11}, 0x400007, 0x6010, 4, false),               // 3 mov edx, [rcx] (au-delà des 5 octets reçus)
        };
        sys[0].regs.rax = 0, sys[0].regs.rsi = 0x6000, sys[0].regs.rdx = 16;
        sys[1].regs.rax = 5;
        CHECK(traceSlice(sys, 2, true, true) == (Slice{0, 1, 2}));
        CHECK(traceSlice(sys, 0, true) == (Slice{0, 1, 2}));
        sys[0].regs.rax = 1; // write : rien d'écrit en mémoire
        CHECK(traceSlice(sys, 2, true, true) == (Slice{1, 2}));
        // Dépendance de contrôle : « if (x != 5) { ecx = 1; [rdx] = ecx; } » non pris → bloc dépendant de x,
        // et ce qu'il écrit en mémoire aussi ; la suite après la jonction ne l'est pas.
        const std::vector<TraceEntry> branch = {
            entry({0x8B, 0x03}, 0x400000, 0x1000, 4, false),               // 0 mov eax, [rbx]
            entry({0x83, 0xF8, 0x05}, 0x400002, 0, 0, false),              // 1 cmp eax, 5
            entry({0x75, 0x07}, 0x400005, 0, 0, false),                    // 2 jne 0x40000E (non pris)
            entry({0xB9, 0x01, 0x00, 0x00, 0x00}, 0x400007, 0, 0, false),  // 3 mov ecx, 1
            entry({0x89, 0x0A}, 0x40000C, 0x2000, 4, true),                // 4 mov [rdx], ecx
            entry({0xBE, 0x02, 0x00, 0x00, 0x00}, 0x40000E, 0, 0, false),  // 5 mov esi, 2 (jonction)
            entry({0x8B, 0x3A}, 0x400013, 0x2000, 4, false),               // 6 mov edi, [rdx]
        };
        CHECK(traceSlice(branch, 0, true) == (Slice{0, 1, 2}));
        CHECK(traceSlice(branch, 0, true, false, 0, 0, true, true) == (Slice{0, 1, 2, 3, 4, 6}));
        // Sens arrière : ce qu'écrit le bloc dépend aussi du saut qui l'a laissé s'exécuter, et de x.
        CHECK(traceSlice(branch, 4, true, true) == (Slice{3, 4}));
        CHECK(traceSlice(branch, 4, true, true, 0, 0, true, true) == (Slice{0, 1, 2, 3, 4}));
        // Saut pris (bloc sauté) : rien ne dépend de lui.
        std::vector<TraceEntry> taken;
        for (size_t k : {0, 1, 2, 5}) taken.push_back(branch[k]);
        taken.push_back(branch[6]);
        CHECK(traceSlice(taken, 0, true, false, 0, 0, true, true) == (Slice{0, 1, 2}));
        // if / else sur deux passages : « then » d'abord (je non pris, jmp vers la fin), puis « else » (je pris) :
        // le jmp vu au premier passage borne le « else » du second.
        const std::vector<TraceEntry> pass1 = {
            entry({0x8B, 0x03}, 0x400000, 0x1000, 4, false),               // mov eax, [rbx]
            entry({0x83, 0xF8, 0x05}, 0x400002, 0, 0, false),              // cmp eax, 5
            entry({0x74, 0x07}, 0x400005, 0, 0, false),                    // je 0x40000E
            entry({0xB9, 0x01, 0x00, 0x00, 0x00}, 0x400007, 0, 0, false),  // mov ecx, 1
            entry({0xEB, 0x05}, 0x40000C, 0, 0, false),                    // jmp 0x400013
            entry({0x89, 0xCE}, 0x400013, 0, 0, false),                    // mov esi, ecx
        };
        std::vector<TraceEntry> ifElse = pass1;
        for (size_t k : {0, 1, 2}) ifElse.push_back(pass1[k]);
        ifElse.push_back(entry({0xB9, 0x02, 0x00, 0x00, 0x00}, 0x40000E, 0, 0, false)); // mov ecx, 2 (else)
        ifElse.push_back(pass1[5]);
        CHECK(traceSlice(ifElse, 0, true, false, 0x1000, 4) == (Slice{0, 1, 2, 6, 7, 8}));
        CHECK(traceSlice(ifElse, 0, true, false, 0x1000, 4, true, true) == (Slice{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}));
        // Boucle : « do { esi = 1; } while (eax != 5) » parcourue deux fois ; le second tour dépend de eax, pas la
        // suite après la sortie.
        const std::vector<TraceEntry> loop = {
            entry({0x8B, 0x03}, 0x400000, 0x1000, 4, false),               // 0 mov eax, [rbx]
            entry({0xBE, 0x01, 0x00, 0x00, 0x00}, 0x400002, 0, 0, false),  // 1 mov esi, 1
            entry({0x83, 0xF8, 0x05}, 0x400007, 0, 0, false),              // 2 cmp eax, 5
            entry({0x75, 0xF6}, 0x40000A, 0, 0, false),                    // 3 jne 0x400002 (pris)
            entry({0xBE, 0x01, 0x00, 0x00, 0x00}, 0x400002, 0, 0, false),  // 4 mov esi, 1
            entry({0x83, 0xF8, 0x05}, 0x400007, 0, 0, false),              // 5 cmp eax, 5
            entry({0x75, 0xF6}, 0x40000A, 0, 0, false),                    // 6 jne (non pris)
            entry({0xBF, 0x02, 0x00, 0x00, 0x00}, 0x40000C, 0, 0, false),  // 7 mov edi, 2
        };
        CHECK(traceSlice(loop, 0, true) == (Slice{0, 2, 3, 5, 6}));
        CHECK(traceSlice(loop, 0, true, false, 0, 0, true, true) == (Slice{0, 2, 3, 4, 5, 6}));
        // Sens arrière depuis le second tour : le saut pris qui y a mené, sa condition, eax.
        CHECK(traceSlice(loop, 4, true, true, 0, 0, true, true) == (Slice{0, 2, 3, 4}));
        // La suite après la boucle ne dépend pas du saut de sortie.
        CHECK(traceSlice(loop, 7, true, true, 0, 0, true, true) == (Slice{7}));
        // movdqu [rdi], xmm0 écrit 16 octets : une lecture de l'octet 12 en dépend.
        std::vector<TraceEntry> sse = {
            entry({0xF3, 0x0F, 0x7F, 0x07}, 0x400000, 0x7000, 8, true),    // 0 movdqu [rdi], xmm0
            entry({0x8B, 0x51, 0x0C}, 0x400004, 0x700C, 4, false),         // 1 mov edx, [rcx+0xC]
            entry({0x83, 0xFA, 0x07}, 0x400007, 0, 0, false),              // 2 cmp edx, 7
        };
        sse[0].memSpan = 16;
        CHECK(traceSlice(sse, 0, true) == (Slice{0, 1, 2}));
        CHECK(traceSlice(sse, 2, true, true) == (Slice{0, 1, 2}));
    }

    std::cout << "== Débogueur : qu'est-ce qui écrit la vie ?\n";
    Watcher w;
    // Le reste de ce test nécessite un vrai accès ptrace. Dans les conteneurs,
    // environnements CI durcis ou machines avec Yama, le scan mémoire reste
    // testable mais le débogueur matériel ne l'est pas. Ne pas transformer
    // cette contrainte d'environnement en cascade de faux échecs.
    if (!w.start(proc.pid(), healthAddr, 4, WatchKind::Write, &err)) {
        std::cout << "  SAUTÉ : accès ptrace indisponible (" << err << ")\n";
        kill(child, SIGKILL);
        waitpid(child, nullptr, 0);
        std::cout << "  Tests nécessitant ptrace ignorés.\n";
        return 0;
    }
    if (!err.empty()) std::cout << "     " << err << "\n";
    sleepMs(800);
    w.stop();
    auto hits = w.hits();
    CHECK(!hits.empty());
    uint64_t writer = 0;
    for (auto& h : hits) {
        auto prev = previousInstruction(proc, h.ip);
        std::cout << "     " << proc.describeAddress(h.ip) << " x" << h.count << "  "
                  << (prev ? prev->text() + " @ " + proc.describeAddress(prev->address) : "?") << "\n";
        if (prev && prev->mnemonic.rfind("sub", 0) == 0) writer = prev->address;
        if (!writer && prev) writer = prev->address;
    }
    CHECK(writer != 0);
    // Le jeu tourne toujours après détachement ?
    int h1 = readHealth();
    sleepMs(700);
    CHECK(readHealth() != h1);

    std::cout << "== Symboles, opérande mémoire, adresses visées\n";
    {
        SymbolTable symtab(proc);
        auto sym = symtab.lookup(writer);
        CHECK(sym && sym->name.find("takeDamage") != std::string::npos);
        if (sym) std::cout << "     " << sym->name << "+" << hexAddress(sym->offset) << "\n";
        auto wi = disassembleOne(proc, writer);
        CHECK(!disassemblerAvailable() || (wi && wi->mem.present));
        if (wi && wi->mem.present) {
            Watcher probe;
            const Instruction insCopy = *wi;
            probe.setAddressProbe([insCopy](const CpuRegisters& r) { return effectiveAddress(insCopy, r, true); });
            CHECK(probe.start(proc.pid(), writer, 1, WatchKind::Execute, &err));
            sleepMs(800);
            probe.stop();
            auto seen = probe.probed();
            bool health = false;
            for (auto& pa : seen) health |= pa.address == healthAddr;
            CHECK(health);
        }
    }

    std::cout << "== Allocation dans le processus\n";
    {
        auto mem = proc.allocate(0x1000, mod->base);
        CHECK(mem.has_value());
        if (!mem) std::cout << "     " << proc.lastError() << "\n";
        if (mem) {
            const uint64_t dist = *mem > mod->base ? *mem - mod->base : mod->base - *mem;
            std::cout << "     " << hexAddress(*mem) << " (à " << hexAddress(dist) << " du module)\n";
            CHECK(dist < 0x80000000ull);
            uint32_t magic = 0xC0DECAFE;
            CHECK(proc.write(*mem + 0x10, &magic, 4) && proc.readValue<uint32_t>(*mem + 0x10) == magic);
            CHECK(proc.release(*mem, 0x1000));
            CHECK(!proc.readValue<uint32_t>(*mem + 0x10).has_value());
        }
        int h1 = readHealth();
        sleepMs(700);
        CHECK(readHealth() != h1); // le jeu tourne toujours
    }

    std::cout << "== Script d'injection de code\n";
    if (disassemblerAvailable()) {
        auto tpl = injectionScript(proc, writer, &err);
        CHECK(tpl.has_value());
        if (tpl) {
            CHECK(PatchScript::check(proc, *tpl, &err));
            if (!err.empty()) std::cout << "     " << err << "\n";
            // Zones modifiées : le saut posé sur l'instruction visée, pas le code injecté.
            auto ranges = PatchScript::patchedRanges(proc, *tpl, &err);
            CHECK(ranges.size() == 1 && ranges[0].first == writer && ranges[0].second >= 5);
            // Modèle tel quel : le code d'origine s'exécute depuis la zone allouée, la vie baisse encore.
            ScriptState st;
            CHECK(PatchScript::run(proc, *tpl, true, st, &err));
            if (!err.empty()) std::cout << "     " << err << "\n";
            CHECK(proc.readValue<uint8_t>(writer) == 0xE9 && st.allocations.size() == 1);
            int h1 = readHealth();
            sleepMs(700);
            CHECK(readHealth() != h1);
            CHECK(PatchScript::run(proc, *tpl, false, st, &err));
            CHECK(proc.readValue<uint8_t>(writer) != 0xE9 && st.allocations.empty());
            // Avec « jmp return » en tête du code ajouté : l'écriture de la vie est sautée.
            std::string skip = *tpl;
            const std::string mark = "newmem:\n";
            skip.insert(skip.find(mark) + mark.size(), "  jmp return\n");
            ScriptState st2;
            CHECK(PatchScript::run(proc, skip, true, st2, &err));
            if (!err.empty()) std::cout << "     " << err << "\n";
            int before = readHealth();
            sleepMs(800);
            CHECK(readHealth() == before);
            CHECK(PatchScript::run(proc, skip, false, st2, &err));
            sleepMs(800);
            CHECK(readHealth() != before);
        }
    }

    std::cout << "== Script de patch d'un saut : commentaire sans adresse absolue\n";
    if (disassemblerAvailable()) {
        std::optional<Instruction> jcc;
        for (auto& i : disassemble(proc, mod->base + 0x1000, 4000))
            if (i.relativeBranch && i.conditional && i.target && proc.moduleAt(*i.target)) {
                jcc = i;
                break;
            }
        CHECK(jcc.has_value());
        if (jcc) {
            auto bytes = jumpPatchBytes(*jcc, JumpPatch::Never, &err);
            auto script = bytes ? replaceScript(proc, jcc->address, *bytes, "test", &err) : std::nullopt;
            CHECK(script.has_value());
            if (script) {
                char abs[32];
                std::snprintf(abs, sizeof abs, "%llx", static_cast<unsigned long long>(*jcc->target));
                std::string lower = *script;
                for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                CHECK(lower.find(abs) == std::string::npos);
                CHECK(script->find(jcc->mnemonic + " " + proc.describeAddress(*jcc->target)) != std::string::npos);
                if (lower.find(abs) != std::string::npos) std::cout << *script;
            }
        }
    }

    std::cout << "== Analyse statique du module\n";
    if (disassemblerAvailable()) {
        SymbolTable syms(proc);
        // Variable globale désignée par son nom : dans les données du module, pas dans son code.
        const auto gWorld = syms.addressOf("g_world");
        CHECK(gWorld && *gWorld > mod->base && *gWorld < mod->end() && syms.addressOf("main") && *gWorld != *syms.addressOf("main"));
        auto an = analyzeModule(proc, &syms, *mod);
        CHECK(an && an->instructions > 100 && !an->functions.empty());
        auto wi = disassembleOne(proc, writer);
        if (an) {
            auto fnNamed = [&](const char* n) -> const AnalyzedFunction* {
                for (auto& f : an->functions)
                    if (f.shortName == n || f.name == n) return &f;
                return nullptr;
            };
            // takeDamage peut être un clone de GCC (« [clone .constprop.0] ») : celle qui contient l'écriture.
            const AnalyzedFunction* take = an->functionAt(writer);
            const AnalyzedFunction* tally = fnNamed("tally");
            CHECK(take && take->name.find("takeDamage") != std::string::npos);
            // takeDamage est appelée depuis main : référence « appel ».
            bool called = false;
            if (take)
                for (auto& r : an->refsTo(take->start)) called |= r.kind == RefKind::Call;
            CHECK(called && take && take->callers >= 1);
            // L'instruction qui écrit la vie apparaît dans les accès à son champ (Player::health = +0x10).
            bool field = false;
            if (wi && wi->mem.present)
                for (auto& u : an->fieldUses(wi->mem.disp)) field |= u.at == writer && u.write;
            CHECK(field);
            // Le switch de tally() : une table bornée de 7 cas, chacun dans la fonction.
            const JumpTable* jt = nullptr;
            for (auto& t : an->jumpTables)
                if (tally && tally->contains(t.jump)) jt = &t;
            CHECK(jt && jt->targets.size() == 7 && jt->bounded && jt->indexReg < 16);
            if (jt) {
                bool inside = true;
                for (auto t : jt->targets) inside &= tally->contains(t);
                CHECK(inside && !an->casesAt(jt->targets[3]).empty());
                // Graphe de tally() : le bloc du switch a une arête « cas » par destination distincte,
                // chaque cas est un bloc, et toutes les arêtes visent un début de bloc.
                auto g = buildFunctionGraph(proc, an.get(), tally->start, &err);
                CHECK(g.has_value());
                if (g) {
                    const BasicBlock* sw = g->blockAt(jt->jump);
                    CHECK(sw && sw->end == jt->jump + disassembleOne(proc, jt->jump)->bytes.size());
                    size_t cases = 0;
                    for (auto& e : sw ? sw->successors : std::vector<BlockEdge>{}) cases += e.kind == EdgeKind::Case;
                    std::set<uint64_t> distinct(jt->targets.begin(), jt->targets.end());
                    CHECK(cases == distinct.size());
                    bool edgesOk = !g->blocks.empty() && g->blocks.front().start == tally->start;
                    bool exits = false;
                    for (auto& b : g->blocks) {
                        exits |= b.exits;
                        for (auto& e : b.successors) edgesOk &= g->blockAt(e.to) && g->blockAt(e.to)->start == e.to;
                    }
                    CHECK(edgesOk && exits);
                    std::cout << "     graphe de tally : " << g->blocks.size() << " blocs\n";
                }
                // Lignes DWARF (testgame est compilé avec -g) : l'entrée de tally() est dans testgame.cpp,
                // au début de la fonction (signature ou « switch » selon l'optimisation), et le texte se lit.
                // Nom lisible dans les expressions : « tally » désigne la fonction (_Z5tallyj).
                {
                    SymbolTable st(proc);
                    setNameResolver([&st](const std::string& n) { return st.addressOf(n); });
                    auto a = evaluateAddress(&proc, "tally+2");
                    CHECK(a && *a == tally->start + 2);
                    setNameResolver({});
                    // « +décalage » : module de la position affichée, sinon module principal.
                    const auto mainMod = proc.mainModule();
                    CHECK(mainMod && evaluateAddressNear(proc, " +1F0", tally->start) == mainMod->base + 0x1F0);
                    CHECK(mainMod && evaluateAddressNear(proc, "+1F0+#16", 0) == mainMod->base + 0x200);
                    for (const auto& m : proc.modules())
                        if (mainMod && m.base != mainMod->base) {
                            CHECK(evaluateAddressNear(proc, "+10", m.base) == m.base + 0x10);
                            break;
                        }
                    CHECK(evaluateAddressNear(proc, "1F00", tally->start) == 0x1F00);
                    CHECK(!evaluateAddressNear(proc, "+", tally->start));
                    // Nom automatique de Ghidra : testgame est PIE, Ghidra le place à 0x100000.
                    CHECK(mainMod && evaluateAddress(&proc, "FUN_00101000") == mainMod->base + 0x1000);
                    CHECK(mainMod && evaluateAddressNear(proc, "DAT_00101000+4", 0) == mainMod->base + 0x1004);
                    CHECK(!evaluateAddress(&proc, "DAT_7f0000000000") && !evaluateAddress(nullptr, "DAT_00101000"));
                }
                if (SourceLines::available()) {
                    SourceLines src(proc);
                    auto line = src.lineAt(tally->start);
                    CHECK(line && line->file.ends_with("testgame.cpp") && line->line > 0);
                    auto text = line ? src.sourceText(*line) : std::nullopt;
                    CHECK(text && (text->find("tally") != std::string::npos || text->find("switch") != std::string::npos ||
                                   text->find('{') != std::string::npos));
                    // Ce que le décompilateur en tire : prototype, donnée globale et structure.
                    const auto damage = syms.addressOf("takeDamage"), stats = syms.addressOf("g_stats");
                    const auto f = damage ? src.functionInfo(*damage) : std::nullopt;
                    CHECK(f && f->name == "takeDamage" && f->returnType == "void" && f->parameters.size() == 2 && f->parameters[0].name == "p" &&
                          f->parameters[0].type == "Player*" && f->parameters[1].type == "int");
                    CHECK(damage && !src.functionInfo(*damage + 1));
                    const auto g = stats ? src.globalInfo(*stats + 4) : std::nullopt; // à l'intérieur aussi
                    CHECK(g && g->name == "g_stats" && static_cast<uint64_t>(g->place) == *stats && g->type.starts_with("int["));
                    const auto player = src.typeInfo(tally->start, "Player");
                    CHECK(player && player->kind == DebugType::Kind::Struct && player->size == 40 && player->fields.size() == 5 &&
                          player->fields[0].type == "char[16]" && player->fields[2].name == "mana" && player->fields[2].offset == 20);
                    CHECK(!src.typeInfo(tally->start, "Inconnu"));
                    if (line) std::cout << "     tally() : " << line->file.substr(line->file.rfind('/') + 1) << ":" << line->line << "\n";
                }
            }
            std::cout << "     " << an->functions.size() << " fonctions, " << an->refs.size() << " références, "
                      << an->jumpTables.size() << " switch(s), " << an->strings.size() << " chaînes\n";
            // Chaîne utilisée par printf : désignée par le code.
            bool fmt = false;
            for (auto& st : an->strings) fmt |= st.text.find("Vie: %d") != std::string::npos && an->refCount(st.address) > 0;
            CHECK(fmt);
            // Chaque chaîne une seule fois : la page du segment de données qui reprend la fin de .rodata n'est pas lue.
            std::set<std::string> texts;
            bool unique = true;
            for (auto& st : an->strings) unique &= texts.insert(st.text).second;
            CHECK(unique);
            // _fini (taille 0 dans .symtab) : bornée à sa section, ni le symbole ni la fonction ne s'étendent au-delà.
            const auto fini = syms.addressOf("_fini");
            const AnalyzedFunction* finiFn = fini ? an->functionAt(*fini) : nullptr;
            CHECK(fini && syms.lookup(*fini) && !syms.lookup(*fini + 0x40) && finiFn && finiFn->size < 0x40 && !an->functionAt(*fini + 0x40));
            // Souche PLT : symbole « printf@plt », de la taille d'une entrée ; même nom pour l'analyse et describe.
            // (printf devient __printf_chk avec _FORTIFY_SOURCE, selon les options de compilation.)
            std::string pltName = "printf@plt";
            if (!syms.addressOf(pltName)) pltName = "__printf_chk@plt";
            const auto plt = syms.addressOf(pltName);
            const auto stub = plt ? syms.lookup(*plt + 2) : std::nullopt;
            CHECK(stub && stub->shortName == pltName && stub->offset == 2 && stub->size == 16);
            CHECK(plt && symbolicName(&syms, an.get(), *plt + 2) == pltName + "+2");
            CHECK(gWorld && symbolicName(&syms, an.get(), *gWorld + 4) == "g_world+4");
            // Les mêmes fonctions retrouvées sans symboles (.eh_frame n'est lu qu'avec la table : code seul).
            const auto bare = analyzeModule(proc, nullptr, *mod);
            size_t real = 0, missing = 0;
            for (const FunctionSymbol& f : syms.moduleFunctions(mod->base)) {
                // _init et _fini ne sont appelées que par la libc, d'après l'en-tête du fichier.
                if (f.size < 16 || f.name.ends_with("@plt") || f.name == "_init" || f.name == "_fini") continue;
                ++real;
                const AnalyzedFunction* g = bare ? bare->functionAt(f.start) : nullptr;
                missing += !g || g->start != f.start;
            }
            CHECK(real >= 4 && missing == 0);
            std::cout << "     sans symboles : " << real - missing << " fonctions sur " << real << "\n";
            // Bornes lues dans .eh_frame : celles des symboles.
            const auto unwound = syms.unwindFunctions(mod->base);
            CHECK(tally && std::find(unwound.begin(), unwound.end(), std::make_pair(tally->start, tally->start + tally->size)) != unwound.end());
        }
        // Débuts de fonctions de Ghidra ; fonctions sans retour ; chemins écrits par rustc.
        {
            const uint8_t prologue[] = {0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20}, probe[] = {0x3B, 0x0D, 1, 2, 3, 4, 0x75, 0x01, 0xC3, 0xE9, 0, 0, 0, 0},
                          inside[] = {0x89, 0x45, 0xFC, 0x8B, 0x45, 0xF8, 0x01, 0xD0};
            CHECK(functionStart(prologue, sizeof prologue, true).known && !functionStart(inside, sizeof inside, true).known);
            CHECK(functionStart(probe, sizeof probe, false).name == "__security_check_cookie");
            for (const char* name : {"exit", "abort@plt", "__stack_chk_fail", "std::terminate", "core::panicking::panic_fmt", "ExitProcess"}) CHECK(neverReturns(name));
            for (const char* name : {"printf", "exit_code", "main", ""}) CHECK(!neverReturns(name));
            auto same = [](std::string_view path, RustSource::Kind kind, std::string_view library, std::string_view file) {
                const RustSource s = rustSource(path);
                return s.kind == kind && s.library == library && s.file == file;
            };
            CHECK(same("src/app.rs", RustSource::Program, "", "app.rs"));
            CHECK(same("src\\ui\\mod.rs", RustSource::Program, "", "ui/mod.rs"));
            CHECK(same("crates/moteur/src/lib.rs", RustSource::Program, "", "crates/moteur/lib.rs"));
            CHECK(same("/home/moi/moteur/src/lib.rs", RustSource::Program, "", "moteur/lib.rs"));
            CHECK(same("/home/moi/.cargo/registry/src/index.crates.io-6f17d22bba15001f/md-5-0.10.6/src/lib.rs", RustSource::Library, "md-5 0.10.6", "md-5/lib.rs"));
            CHECK(same("C:\\Users\\moi\\.cargo\\registry\\src\\index.crates.io-1949cf8c6b5b557f\\egui-0.31.1\\src\\data\\input.rs", RustSource::Library, "egui 0.31.1",
                       "egui/data/input.rs"));
            CHECK(same("/cargo/registry/25cdd57fae9f0462\\hashbrown-0.17.1\\src\\raw.rs", RustSource::Library, "hashbrown 0.17.1", "hashbrown/raw.rs"));
            CHECK(same("/rust/deps/gimli-0.34.0/src/read/line.rs", RustSource::Library, "gimli 0.34.0", "gimli/read/line.rs"));
            CHECK(same("/rustc/58cf8f9c3/library/core/src/str/mod.rs", RustSource::Library, "Rust std", "core/str/mod.rs"));
            CHECK(same("library/std/src/io/mod.rs", RustSource::Library, "Rust std", "std/io/mod.rs"));
            CHECK(same("/home/moi/.cargo/git/checkouts/winit-a1b2c3d4/0f1e2d3/src/window.rs", RustSource::Library, "winit", "winit/window.rs"));
            CHECK(same("/x/target/release/build/glutin_glx_sys-d0b58af0d1281cd6/out/glx_bindings.rs", RustSource::Unknown, "", ""));
        }
        // « module!symbole » : ce module seulement, nom avec ou sans extension.
        {
            const auto libcPrintf = syms.addressOf("libc.so.6!printf");
            CHECK(syms.addressOf("testgame!main") == syms.addressOf("main") && libcPrintf && syms.addressOf("LIBC!printf") == libcPrintf);
            CHECK(!syms.addressOf("libc.so.6!main") && !syms.addressOf("absent.dll!main"));
        }
        // Saut pris ou non d'après les drapeaux et rcx.
        {
            auto one = [](std::initializer_list<uint8_t> b) {
                std::vector<uint8_t> v(b);
                return disassemble(v.data(), v.size(), 0x1000, true, 1).at(0);
            };
            CpuRegisters rg{};
            rg.rflags = 0x40; // ZF
            CHECK(branchTaken(one({0x74, 0x10}), rg, true) == true);   // je
            CHECK(branchTaken(one({0x75, 0x10}), rg, true) == false);  // jne
            CHECK(branchTaken(one({0x7E, 0x10}), rg, true) == true);   // jle
            CHECK(branchTaken(one({0x7F, 0x10}), rg, true) == false);  // jg
            rg.rflags = 0x880; // SF et OF
            CHECK(branchTaken(one({0x7D, 0x10}), rg, true) == true);   // jge
            CHECK(branchTaken(one({0x7C, 0x10}), rg, true) == false);  // jl
            rg.rflags = 0x1;   // CF
            CHECK(branchTaken(one({0x72, 0x10}), rg, true) == true);   // jb
            CHECK(branchTaken(one({0x77, 0x10}), rg, true) == false);  // ja
            CHECK(branchTaken(one({0x76, 0x10}), rg, true) == true);   // jbe
            rg.rcx = 1;
            CHECK(branchTaken(one({0xE2, 0x10}), rg, true) == false);  // loop (rcx devient 0)
            CHECK(branchTaken(one({0xE3, 0x10}), rg, true) == false);  // jrcxz
            rg.rcx = 0x100000000ull;
            CHECK(branchTaken(one({0x67, 0xE3, 0x10}), rg, true) == true); // jecxz
            rg.rcx = 2;
            CHECK(branchTaken(one({0xE2, 0x10}), rg, true) == true);   // loop
            CHECK(branchTaken(one({0xE1, 0x10}), rg, true) == false);  // loope (ZF à 0)
            CHECK(!branchTaken(one({0xEB, 0x10}), rg, true));          // jmp : pas de condition
            // fs: / gs: : base du segment ajoutée quand elle est connue (canari de pile fs:[0x28]).
            {
                CpuRegisters sr{};
                const auto canary = one({0x64, 0x48, 0x8B, 0x04, 0x25, 0x28, 0, 0, 0}); // mov rax, fs:[0x28]
                CHECK(!effectiveAddress(canary, sr, true));
                sr.fsBase = 0x7f0000001000;
                CHECK(effectiveAddress(canary, sr, true) == 0x7f0000001028ull);
                sr.gsBase = 0x500000;
                CHECK(effectiveAddress(one({0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0, 0, 0}), sr, true) == 0x500030ull); // gs:[0x30]
            }
            // Texte dans une valeur immédiate (« OpenSesa »), pas dans une petite constante.
            CHECK(immediateAscii(one({0x48, 0xBA, 0x4F, 0x70, 0x65, 0x6E, 0x53, 0x65, 0x73, 0x61})) == "OpenSesa");
            CHECK(immediateAscii(one({0xB8, 0x6B, 0x65, 0x79, 0x21})) == "key!");          // mov eax, "key!"
            CHECK(!immediateAscii(one({0xB8, 0x10, 0x00, 0x00, 0x00})));                    // mov eax, 0x10
        }
        // Patchs de saut conditionnel (rel8 et rel32).
        const uint8_t jz8[] = {0x74, 0x10}, jz32[] = {0x0F, 0x84, 0x00, 0x01, 0x00, 0x00};
        auto i8 = disassemble(jz8, 2, 0x1000, true, 1), i32 = disassemble(jz32, 6, 0x2000, true, 1);
        CHECK(jumpPatchBytes(i8[0], JumpPatch::Invert, &err) == std::vector<uint8_t>({0x75, 0x10}));
        CHECK(jumpPatchBytes(i8[0], JumpPatch::Always, &err) == std::vector<uint8_t>({0xEB, 0x10}));
        CHECK(jumpPatchBytes(i32[0], JumpPatch::Never, &err) == std::vector<uint8_t>(6, 0x90));
        auto always = jumpPatchBytes(i32[0], JumpPatch::Always, &err);
        auto j = always ? disassemble(always->data(), always->size(), 0x2000, true, 1) : std::vector<Instruction>{};
        CHECK(!j.empty() && j[0].mnemonic == "jmp" && j[0].target == i32[0].target);
        // Redirection : même condition, nouvelle destination ; un saut court ne va pas au-delà de ±127.
        auto red = jumpPatchBytes(i32[0], JumpPatch::Redirect, &err, 0x1800);
        auto r = red ? disassemble(red->data(), red->size(), 0x2000, true, 1) : std::vector<Instruction>{};
        CHECK(!r.empty() && r[0].mnemonic == "je" && r[0].target == 0x1800);
        CHECK(jumpPatchBytes(i8[0], JumpPatch::Redirect, &err, 0x1000 + 2 + 0x40) == std::vector<uint8_t>({0x74, 0x40}));
        CHECK(!jumpPatchBytes(i8[0], JumpPatch::Redirect, &err, 0x5000));
        // Capture d'un registre : le pointeur reçoit la base de la structure (Player*).
        if (wi && wi->mem.present && wi->mem.base < 16) {
            static const char* regs[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                                         "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
            std::string ptr;
            auto cap = injectionScript(proc, writer, &err, regs[wi->mem.base], &ptr);
            CHECK(cap.has_value());
            ScriptState cs;
            if (cap && PatchScript::run(proc, *cap, true, cs, &err)) {
                const int before = readHealth();
                for (int t = 0; t < 200 && readHealth() == before; ++t) sleepMs(20);
                auto healthViaPtr = evaluateAddress(&proc, "[" + ptr + "]+#" + std::to_string(wi->mem.disp), &err);
                CHECK(healthViaPtr == healthAddr);
                CHECK(PatchScript::run(proc, *cap, false, cs, &err));
            } else {
                CHECK(false);
                std::cout << "     " << err << "\n";
            }
        }
    }
    CHECK(plausibleFloat(0x40200000, 4) == std::string("2.5") && plausibleFloat(0x3F800000, 4) == std::string("1.0"));
    CHECK(!plausibleFloat(10000, 4) && !plausibleFloat(0, 4));

    std::cout << "== Script : NOP de l'instruction d'écriture\n";
    std::string sig, modName;
    auto signature = makeSignature(proc, writer, &modName, &err);
    if (disassemblerAvailable())
        CHECK(signature.has_value());
    else
        std::cout << "  SAUTÉ signature AOB et script NOP : Capstone absent\n";
    auto ins = disassembleOne(proc, writer);
    if (signature && ins) {
        std::cout << "     signature : " << *signature << " (" << modName << ")\n";
        std::string script = "[ENABLE]\naobscanmodule(DMG, " + modName + ", " + *signature +
                             ")\nregistersymbol(DMG)\nDMG:\n  nop " + std::to_string(ins->bytes.size()) +
                             "\n[DISABLE]\nunregistersymbol(DMG)\n";
        ScriptState st;
        CHECK(PatchScript::run(proc, script, true, st, &err));
        if (!err.empty()) std::cout << "     " << err << "\n";
        CHECK(proc.symbol("DMG").has_value());
        int before = readHealth();
        sleepMs(800);
        CHECK(readHealth() == before);
        CHECK(PatchScript::run(proc, script, false, st, &err));
        sleepMs(800);
        CHECK(readHealth() != before);
    }

    std::cout << "== Débogueur intégré\n";
    {
        CpuRegisters cr;
        cr.rax = 5;
        cr.rdi = 0x10;
        cr.r9 = 0x1234;
        CHECK(DebugSession::evaluateCondition(nullptr, "rax == 5 && rdi > f", cr, nullptr) == true);
        CHECK(DebugSession::evaluateCondition(nullptr, "eax == 6 || al == #5", cr, nullptr) == true);
        CHECK(DebugSession::evaluateCondition(nullptr, "r9w != 1234", cr, nullptr) == false);
        CHECK(DebugSession::evaluateCondition(nullptr, "rax", cr, nullptr) == true);
        CHECK(!DebugSession::evaluateCondition(nullptr, "rax == ", cr, nullptr).has_value());
    }
    if (disassemblerAvailable() && writer) {
        DebugSession dbg(proc);
        std::mutex m;
        std::condition_variable cv;
        std::vector<StopEvent> events;
        dbg.setListener([&](const StopEvent& e) {
            std::lock_guard lock(m);
            events.push_back(e);
            cv.notify_all();
        });
        auto waitStop = [&](int ms) -> std::optional<StopEvent> {
            std::unique_lock lock(m);
            if (!cv.wait_for(lock, std::chrono::milliseconds(ms), [&] { return !events.empty(); })) return std::nullopt;
            auto e = events.front();
            events.erase(events.begin());
            return e;
        };
        CHECK(dbg.attach(&err));
        if (!err.empty()) std::cout << "     " << err << "\n";
        CHECK(DebugSession::forPid(proc.pid()) == &dbg);
        uint8_t orig = 0, raw = 0, masked = 0;
        proc.readRaw(writer, &orig, 1);
        const int bp = dbg.addBreakpoint(writer, WatchKind::Execute, 1, false, &err);
        CHECK(bp != 0);
        proc.readRaw(writer, &raw, 1);
        proc.read(writer, &masked, 1);
        CHECK(raw == 0xCC && masked == orig); // int3 invisible pour les lectures
        auto e = waitStop(4000);
        CHECK(e && e->reason == StopReason::Breakpoint && e->address == writer && e->breakpoint == bp);
        CHECK(dbg.stopped());
        auto regs = e ? dbg.registers(e->threadId) : std::nullopt;
        CHECK(regs && regs->rip == writer);
        int frozen = readHealth();
        sleepMs(500);
        CHECK(readHealth() == frozen); // jeu arrêté

        std::cout << "  -- pas à pas détaillé\n";
        auto wi = disassembleOne(proc, writer);
        dbg.stepInto();
        e = waitStop(3000);
        CHECK(e && e->reason == StopReason::Step && wi && e->address == wi->end());
        CHECK(regs && readHealth() == static_cast<int32_t>(regs->rax)); // l'écriture a eu lieu
        proc.readRaw(writer, &raw, 1);
        CHECK(raw == 0xCC); // int3 reposé après le pas

        std::cout << "  -- condition, pause\n";
        dbg.resume();
        e = waitStop(4000);
        CHECK(e && e->reason == StopReason::Breakpoint);
        CHECK(dbg.setBreakpointCondition(bp, "rax == 12345678", &err));
        CHECK(!dbg.setBreakpointCondition(bp, "rax ==", &err));
        dbg.resume();
        CHECK(!waitStop(1500)); // condition fausse : pas d'arrêt
        dbg.pause();
        e = waitStop(3000);
        CHECK(e && e->reason == StopReason::Pause);
        CHECK(dbg.removeBreakpoint(bp));
        proc.readRaw(writer, &raw, 1);
        CHECK(raw == orig);

        std::cout << "  -- exécuter jusqu'à, pas à pas sortant, principal\n";
        dbg.runTo(writer);
        e = waitStop(4000);
        CHECK(e && e->address == writer);
        dbg.stepOut();
        e = waitStop(4000);
        auto call = e ? previousInstruction(proc, e->address) : std::nullopt;
        CHECK(e && e->reason == StopReason::Step && call && call->isCall);
        if (call) {
            std::cout << "     retour en " << proc.describeAddress(e->address) << " après " << call->text() << "\n";
            dbg.runTo(call->address);
            e = waitStop(4000);
            CHECK(e && e->address == call->address);
            dbg.stepOver();
            e = waitStop(4000);
            CHECK(e && e->reason == StopReason::Step && e->address == call->end());
        }

        std::cout << "  -- trace\n";
        dbg.runTo(writer);
        waitStop(4000);
        dbg.trace(12, false);
        e = waitStop(4000);
        auto log = dbg.traceLog();
        CHECK(e && e->reason == StopReason::Trace && log.size() == 12 && log.front().address == writer);

        std::cout << "  -- registres\n";
        if (e) {
            auto r = dbg.registers(e->threadId);
            CHECK(r.has_value());
            if (r) {
                CpuRegisters changed = *r;
                changed.rbx = 0x1122334455667788ull;
                CHECK(dbg.setRegisters(e->threadId, changed, &err));
                CHECK(dbg.registers(e->threadId)->rbx == 0x1122334455667788ull);
                changed.rbx = r->rbx;
                dbg.setRegisters(e->threadId, changed, &err);
            }
            CHECK(dbg.xmm(e->threadId).count == 16);
        }

        std::cout << "  -- point d'arrêt matériel en écriture\n";
        const int hw = dbg.addBreakpoint(healthAddr, WatchKind::Write, 4, true, &err);
        CHECK(hw != 0);
        dbg.resume();
        e = waitStop(4000);
        CHECK(e && e->breakpoint == hw && wi && e->address == wi->end()); // arrêt après l'écriture
        CHECK(dbg.removeBreakpoint(hw));

        std::cout << "  -- surveillance et allocation à travers la session\n";
        dbg.resume();
        Watcher w;
        CHECK(w.start(proc.pid(), healthAddr, 4, WatchKind::Write, &err));
        sleepMs(1500);
        auto hits = w.hits();
        CHECK(!hits.empty() && wi && hits.front().ip == wi->end());
        w.stop();
        auto mem = proc.allocate(0x1000, writer);
        CHECK(mem.has_value());
        if (mem) CHECK(proc.release(*mem, 0x1000));
        CHECK(!waitStop(200)); // aucun arrêt parasite

        std::cout << "  -- détachement\n";
        dbg.addBreakpoint(writer, WatchKind::Execute, 1, false, &err);
        dbg.detach();
        CHECK(!dbg.attached() && DebugSession::forPid(proc.pid()) == nullptr);
        proc.readRaw(writer, &raw, 1);
        CHECK(raw == orig);
        int h0 = readHealth();
        sleepMs(1000);
        CHECK(readHealth() != h0); // le jeu tourne

        std::cout << "  -- modifier les registres à cet endroit\n";
        {
            CpuRegisters t;
            t.rax = 5;
            t.rbx = 7;
            CHECK(DebugSession::applyAssignments(nullptr, "rax = rbx; rbx = rax; ecx = #10; al = ff", t, nullptr));
            CHECK(t.rax == 0xFF && t.rbx == 5 && t.rcx == 10); // valeurs lues avant affectation ; al ne touche que l'octet bas
            std::string e2;
            CHECK(!DebugSession::applyAssignments(nullptr, "zz = 1", t, &e2) && !e2.empty());
            CHECK(dbg.attach(&err));
            // « mov [rdi+10], eax » : eax = 9999 juste avant l'écriture → la vie devient 9999 à chaque coup.
            const int sb = dbg.addBreakpoint(writer, WatchKind::Execute, 1, false, &err);
            CHECK(sb && dbg.setBreakpointAssignments(sb, "eax = #9999", &err));
            CHECK(!dbg.setBreakpointAssignments(sb, "eax = ", &err));
            sleepMs(1500);
            CHECK(readHealth() == 9999 || readHealth() == 9999 - 7);
            CHECK(!dbg.stopped()); // le jeu n'a pas été arrêté
            auto bl = dbg.breakpoints();
            CHECK(bl.size() == 1 && bl[0].action == BreakpointAction::SetRegisters && bl[0].hits > 0);
            dbg.detach();
        }

        std::cout << "  -- lancer sous le débogueur (arrêt au point d'entrée)\n";
        {
            Process lp;
            DebugSession ld(lp);
            std::vector<StopEvent> lev;
            ld.setListener([&](const StopEvent& ev) {
                std::lock_guard lock(m);
                lev.push_back(ev);
                cv.notify_all();
            });
            const uint32_t lpid = ld.launch(argv[1], {}, &err);
            CHECK(lpid != 0);
            if (lpid) {
                CHECK(ld.attached() && ld.stopped());
                CHECK(lp.open(lpid));
                ld.runToEntry();
                std::unique_lock lock(m);
                cv.wait_for(lock, std::chrono::seconds(4), [&] { return !lev.empty(); });
                auto le = lev.empty() ? std::nullopt : std::optional(lev.front());
                lock.unlock();
                auto lm = lp.findModule("testgame");
                CHECK(le && le->reason == StopReason::Step && lm && le->address > lm->base);
                if (le) std::cout << "     arrêt à " << std::hex << le->address - lm->base << std::dec << " : " << le->message << "\n";
                auto ins = le ? disassembleOne(lp, le->address) : std::nullopt;
                CHECK(ins && ins->bytes.size() && ins->bytes[0] != 0xCC); // int3 temporaire retiré / masqué
                // Pas à pas sur une instruction syscall (getpid de la libc : mov eax, 0x27 ; syscall) : le noyau signale
                // la fin du pas sans le bit BS de DR6 ; le SIGTRAP ne doit pas être transmis au programme (il en mourait).
                {
                    std::optional<uint64_t> sys;
                    const uint8_t pat[] = {0xB8, 0x27, 0x00, 0x00, 0x00, 0x0F, 0x05};
                    for (const auto& r : lp.regions()) {
                        if (!r.executable || r.size > (64u << 20) || sys) continue;
                        std::vector<uint8_t> code(r.size);
                        code.resize(lp.read(r.base, code.data(), code.size()));
                        auto it = std::search(code.begin(), code.end(), std::begin(pat), std::end(pat));
                        if (it != code.end()) sys = r.base + static_cast<uint64_t>(it - code.begin()) + 5;
                    }
                    CHECK(sys.has_value());
                    auto regs = ld.registers(ld.currentThread());
                    if (sys && regs) {
                        CpuRegisters moved = *regs;
                        moved.rip = *sys;
                        moved.rax = 0x27;
                        CHECK(ld.setRegisters(ld.currentThread(), moved, &err));
                        lock.lock();
                        lev.clear();
                        lock.unlock();
                        ld.stepInto();
                        lock.lock();
                        cv.wait_for(lock, std::chrono::seconds(4), [&] { return !lev.empty(); });
                        auto se = lev.empty() ? std::nullopt : std::optional(lev.front());
                        lock.unlock();
                        CHECK(se && se->reason == StopReason::Step && se->address == *sys + 2);
                        auto after = ld.registers(ld.currentThread());
                        CHECK(after && after->rax == lpid); // getpid() exécuté
                    }
                }
                ld.detach();
                ::kill(static_cast<pid_t>(lpid), SIGKILL);
                int st = 0;
                CHECK(::waitpid(static_cast<pid_t>(lpid), &st, 0) == static_cast<pid_t>(lpid)); // pas de zombie
            }
        }

        std::cout << "  -- mode furtif (ptrace(TRACEME), TracerPid)\n";
        if (argc < 3) {
            std::cout << "  SAUTÉ : chemin de stealthprobe absent\n";
        } else {
            // Lance la sonde et renvoie ce qu'elle a constaté ; 'traced' : arrêt sur SIGUSR1 puis trace pas à pas.
            auto probe = [&](bool stealth, bool traced) -> std::string {
                const std::string out = "/tmp/dollydbg_stealthprobe_" + std::to_string(getpid()) + ".txt";
                ::unlink(out.c_str());
                ::setenv("STEALTHPROBE_OUT", out.c_str(), 1);
                if (traced) ::setenv("STEALTHPROBE_SIGNAL", "1", 1);
                else ::unsetenv("STEALTHPROBE_SIGNAL");
                std::mutex m; // déclarés avant la session : ses rappels s'en servent jusqu'à sa destruction
                std::condition_variable cv;
                std::vector<StopEvent> sev;
                std::vector<std::string> logs;
                Process sp;
                DebugSession sd(sp);
                sd.setListener([&](const StopEvent& ev) {
                    std::lock_guard lock(m);
                    sev.push_back(ev);
                    cv.notify_all();
                });
                sd.setLogListener([&](const std::string& s) {
                    std::lock_guard lock(m);
                    logs.push_back(s);
                });
                sd.setStealth(stealth);
                sd.setSignalPolicy(SIGUSR1, {true, false});
                std::string serr;
                const uint32_t spid = sd.launch(argv[2], {}, &serr);
                CHECK(spid != 0);
                if (!spid) return {};
                CHECK(sp.open(spid));
                auto waitFor = [&](StopReason r) {
                    std::unique_lock lock(m);
                    const bool ok = cv.wait_for(lock, std::chrono::seconds(20), [&] { return !sev.empty(); });
                    const bool match = ok && sev.front().reason == r;
                    if (ok) sev.erase(sev.begin());
                    return match;
                };
                sd.runToEntry();
                CHECK(waitFor(StopReason::Step));
                sd.resume();
                if (traced) {
                    CHECK(waitFor(StopReason::Signal));
                    sd.trace(1'000'000, false); // toute la suite pas à pas, appels système compris, jusqu'à la fin
                }
                const bool exited = waitFor(StopReason::Exited);
                CHECK(exited);
                if (!exited) {
                    sd.detach();
                    ::kill(static_cast<pid_t>(spid), SIGKILL);
                }
                int st = 0;
                ::waitpid(static_cast<pid_t>(spid), &st, exited ? WNOHANG : 0);
                std::ifstream f(out);
                std::string line;
                std::getline(f, line);
                ::unlink(out.c_str());
                std::lock_guard lock(m);
                std::cout << "     " << (stealth ? "furtif" : "normal") << (traced ? ", tracé" : "") << " : " << line << " ("
                          << logs.size() << " corrections)\n";
                return line;
            };
            // Trace limitée au module : de main à son ret, les appels à la libc sont franchis d'un coup.
            {
                std::mutex m;
                std::condition_variable cv;
                std::vector<StopEvent> tev;
                Process tp;
                DebugSession td(tp);
                td.setListener([&](const StopEvent& ev) {
                    std::lock_guard lock(m);
                    tev.push_back(ev);
                    cv.notify_all();
                });
                auto next = [&]() -> std::optional<StopEvent> {
                    std::unique_lock lock(m);
                    if (!cv.wait_for(lock, std::chrono::seconds(20), [&] { return !tev.empty(); })) return std::nullopt;
                    StopEvent ev = tev.front();
                    tev.erase(tev.begin());
                    return ev;
                };
                ::unsetenv("STEALTHPROBE_SIGNAL");
                ::setenv("STEALTHPROBE_OUT", "/dev/null", 1);
                std::string terr;
                const uint32_t tpid = td.launch(argv[2], {}, &terr);
                CHECK(tpid != 0 && tp.open(tpid));
                td.runToEntry();
                CHECK(next().has_value());
                SymbolTable tsyms(tp);
                const auto mainAt = tsyms.addressOf("main");
                const auto mod = tp.mainModule();
                CHECK(mainAt && mod);
                // Symbole sans taille au milieu de .text : jusqu'au symbole suivant, puis borné par l'analyse.
                if (const auto bare = tsyms.addressOf("nosize_probe"); mod && bare) {
                    CHECK(tsyms.lookup(*bare + 0x20) && tsyms.lookup(*bare + 0x20)->start == *bare);
                    const auto tan = analyzeModule(tp, &tsyms, *mod);
                    CHECK(tan != nullptr);
                    if (tan) tsyms.setFunctionRanges(mod->base, tan->functionRanges());
                    const auto inside = tsyms.lookup(*bare + 2);
                    CHECK(inside && inside->shortName == "nosize_probe" && inside->offset == 2);
                    CHECK(!tsyms.lookup(*bare + 3) && !tsyms.lookup(*bare + 0x20));
                    CHECK(tsyms.lookup(*bare + 0x40) && tsyms.lookup(*bare + 0x40)->shortName == "sized_probe");
                } else {
                    CHECK(!"nosize_probe introuvable");
                }
                if (mainAt && mod) {
                    CHECK(td.addBreakpoint(*mainAt, WatchKind::Execute, 1, false, &terr) != 0);
                    td.resume();
                    auto hit = next();
                    CHECK(hit && hit->reason == StopReason::Breakpoint);
                    td.trace(1'000'000, false, mod->base, mod->end());
                    auto done = next();
                    CHECK(done && done->reason == StopReason::Trace && !done->message.empty()); // sortie du module par le ret de main
                    const auto tlog = td.traceLog();
                    bool inside = !tlog.empty();
                    for (const TraceEntry& e : tlog) inside = inside && e.address >= mod->base && e.address < mod->end();
                    CHECK(inside && tlog.size() > 20 && tlog.size() < 5000 && tlog.back().length == 1 && tlog.back().bytes[0] == 0xC3);
                    std::cout << "     trace dans le module : " << tlog.size() << " instructions, aucune hors de " << mod->name << "\n";
                    td.resume();
                    auto end = next();
                    CHECK(end && end->reason == StopReason::Exited);
                    if (!end || end->reason != StopReason::Exited) {
                        td.detach();
                        ::kill(static_cast<pid_t>(tpid), SIGKILL);
                    }
                }
                int st = 0;
                ::waitpid(static_cast<pid_t>(tpid), &st, 0);
            }
            // Parent vu par le programme : core_test sans le mode furtif, l'interpréteur de commandes avec.
            const char* shellEnv = std::getenv("SHELL");
            const std::string shellPath = shellEnv && *shellEnv == '/' ? shellEnv : "/usr/bin/bash";
            const std::string shellName = shellPath.substr(shellPath.rfind('/') + 1);
            const std::string ppid = " ppid=" + std::to_string(getpid()) + " parent=" + shellName + " exe=" + shellName;
            const std::string seen = probe(false, false); // débogueur visible : TracerPid est le fil qui trace
            CHECK(seen.find("tracerpid=") == 0 && seen.find("tracerpid=0 ") != 0 && seen.find(" traceme=-1 traceme2=-1") != std::string::npos);
            CHECK(seen.find(" parent=core_test exe=core_test") != std::string::npos);
            const std::string hidden = "tracerpid=0 traceme=0 traceme2=-1 tracerpid2=" + std::to_string(getpid()) + ppid;
            CHECK(probe(true, false) == hidden);
            CHECK(probe(true, true) == hidden); // pas à pas sur les appels système : mêmes corrections

            // Arrêt sur appel système : openat arrête à l'entrée puis à la sortie, ptrace et exit_group vont au journal.
            {
                CHECK(syscallNumber("openat") == 257 && syscallName(257) == "openat" && syscallNumber("0x101") == 257);
                CHECK(syscallNumber("pas_un_appel") == -1 && syscallName(99999) == "syscall_99999");
                // Programmes 32 bits : table i386, équivalents x86-64 d'après le nom.
                CHECK(syscallNameI386(5) == "open" && syscallI386ToX64(5) == 2 && syscallI386ToX64(3) == 0);
                CHECK(syscallNameI386(192) == "mmap2" && syscallI386ToX64(192) == -1);
                CHECK(syscallI386ToX64(90) == -1 && syscallI386ToX64(295) == 257); // mmap à structure ; openat
                CHECK(syscallNameI386(99999) == "syscall_99999" && syscallI386ToX64(99999) == -1);
                CHECK(formatSyscall(syscallNumber("openat"), {static_cast<uint64_t>(-100), 0, 0x80000, 0, 0, 0}) ==
                      "openat(AT_FDCWD, NULL, O_RDONLY|O_CLOEXEC, 0)");
                CHECK(formatSyscall(syscallNumber("openat"), {3, 0, 0x241, 0644, 0, 0}) == "openat(3, NULL, O_WRONLY|O_CREAT|O_TRUNC, 0644)");
                CHECK(formatSyscall(syscallNumber("mmap"), {0, 4096, 3, 0x22, static_cast<uint64_t>(-1), 0}) ==
                      "mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)");
                CHECK(formatSyscall(syscallNumber("mprotect"), {0x1000, 4096, 0, 0, 0, 0}) == "mprotect(0x1000, 4096, PROT_NONE)");
                CHECK(formatSyscall(syscallNumber("mprotect"), {0x1000, 4096, 0x1000005, 0, 0, 0}) ==
                      "mprotect(0x1000, 4096, PROT_READ|PROT_EXEC|0x1000000)");
                CHECK(formatSyscall(syscallNumber("ptrace"), {0, 0, 0, 0, 0, 0}) == "ptrace(PTRACE_TRACEME, 0, NULL, NULL)");
                CHECK(formatSyscallResult(static_cast<uint64_t>(-2)) == "-2 (ENOENT)" && formatSyscallResult(3) == "3");
                std::mutex m;
                std::condition_variable cv;
                std::vector<StopEvent> cev;
                std::vector<std::string> logs;
                Process cp;
                DebugSession cd(cp);
                cd.setListener([&](const StopEvent& ev) {
                    std::lock_guard lock(m);
                    cev.push_back(ev);
                    cv.notify_all();
                });
                cd.setLogListener([&](const std::string& l) {
                    std::lock_guard lock(m);
                    logs.push_back(l);
                });
                auto next = [&]() -> std::optional<StopEvent> {
                    std::unique_lock lock(m);
                    if (!cv.wait_for(lock, std::chrono::seconds(20), [&] { return !cev.empty(); })) return std::nullopt;
                    StopEvent ev = cev.front();
                    cev.erase(cev.begin());
                    return ev;
                };
                ::unsetenv("STEALTHPROBE_SIGNAL");
                ::setenv("STEALTHPROBE_OUT", "/dev/null", 1);
                std::string cerr2;
                const uint32_t cpid = cd.launch(argv[2], {}, &cerr2);
                CHECK(cpid != 0 && cp.open(cpid));
                cd.runToEntry();
                CHECK(next().has_value());
                const long openat = syscallNumber("openat");
                cd.setSyscallCatches({{openat, true}, {syscallNumber("ptrace"), false}, {syscallNumber("exit_group"), false}});
                CHECK(cd.syscallCatches().size() == 3);
                cd.resume();
                // Les premiers openat sont ceux de la libc ; celui de la sonde lit /proc/self/status.
                std::optional<StopEvent> entry;
                for (int i = 0; i < 200; ++i) {
                    auto ev = next();
                    if (!ev || ev->reason != StopReason::Syscall) break;
                    if (!ev->syscallExit && ev->message.find("\"/proc/self/status\"") != std::string::npos) {
                        entry = ev;
                        break;
                    }
                    cd.resume();
                }
                CHECK(entry && entry->syscall == openat);
                if (entry) {
                    std::cout << "     " << entry->message << "\n";
                    const auto regs = cd.registers(entry->threadId);
                    char path[32] = {};
                    CHECK(regs && cp.read(regs->rsi, path, 17) == 17 && std::string(path) == "/proc/self/status");
                    cd.resume();
                    auto ret = next();
                    CHECK(ret && ret->reason == StopReason::Syscall && ret->syscallExit && ret->syscall == openat);
                    if (ret) {
                        const auto after = cd.registers(ret->threadId);
                        CHECK(after && static_cast<int64_t>(after->rax) >= 3 &&
                              ret->message.find("\"/proc/self/status\", ") != std::string::npos &&
                              ret->message.find(") = " + std::to_string(after->rax)) != std::string::npos);
                        std::cout << "     " << ret->message << "\n";
                        // Pas à pas depuis la sortie de l'appel, puis plus aucun arrêt : seulement le journal.
                        cd.stepInto();
                        auto st = next();
                        CHECK(st && st->reason == StopReason::Step);
                    }
                }
                cd.setSyscallCatches({{syscallNumber("ptrace"), false}, {syscallNumber("exit_group"), false}});
                cd.resume();
                auto end = next();
                CHECK(end && end->reason == StopReason::Exited);
                if (!end || end->reason != StopReason::Exited) {
                    cd.detach();
                    ::kill(static_cast<pid_t>(cpid), SIGKILL);
                }
                int st = 0;
                ::waitpid(static_cast<pid_t>(cpid), &st, 0);
                std::lock_guard lock(m);
                int traceme = 0, exits = 0;
                for (const std::string& l : logs) {
                    if (l.find("ptrace(PTRACE_TRACEME, 0, NULL, NULL) = -1 (EPERM)") != std::string::npos) ++traceme;
                    if (l.find("exit_group(0)") != std::string::npos) ++exits;
                }
                CHECK(traceme == 2 && exits == 1);
                std::cout << "     journal : " << logs.size() << " lignes, dont " << traceme << " ptrace(TRACEME) et " << exits
                          << " exit_group\n";
            }
        }

        std::cout << "  -- temps caché (vDSO retiré, horloges corrigées, rdtsc émulée)\n";
        if (argc < 4) {
            std::cout << "  SAUTÉ : chemin de timeprobe absent\n";
        } else {
            struct Probe {
                long long vdso = -1, loopUs = -1, loopTsc = -1, threadTsc = -1, sleepUs = -1, waitUs = -1, untilUs = -1;
                long long traceMs = 0; // durée réelle de la trace de la boucle
                bool hidden = false;   // DebugSession::timeHidden()
            };
            // Lance la sonde ; 'traced' : la boucle chronométrée est exécutée pas à pas (de SIGUSR1 à SIGUSR2).
            auto probe = [&](bool hide, bool traced) -> Probe {
                Probe pr;
                const std::string out = "/tmp/dollydbg_timeprobe_" + std::to_string(getpid()) + ".txt";
                ::unlink(out.c_str());
                ::setenv("TIMEPROBE_OUT", out.c_str(), 1);
                if (traced) ::setenv("TIMEPROBE_SIGNAL", "1", 1);
                else ::unsetenv("TIMEPROBE_SIGNAL");
                std::mutex m;
                std::condition_variable cv;
                std::vector<StopEvent> sev;
                Process sp;
                DebugSession sd(sp);
                sd.setListener([&](const StopEvent& ev) {
                    std::lock_guard lock(m);
                    sev.push_back(ev);
                    cv.notify_all();
                });
                sd.setHideTime(hide);
                sd.setSignalPolicy(SIGUSR1, {true, false});
                sd.setSignalPolicy(SIGUSR2, {true, false});
                std::string serr;
                const uint32_t spid = sd.launch(argv[3], {}, &serr);
                CHECK(spid != 0);
                if (!spid) return pr;
                CHECK(sp.open(spid));
                pr.hidden = sd.timeHidden();
                auto waitFor = [&](StopReason r, int seconds = 20) {
                    std::unique_lock lock(m);
                    const bool ok = cv.wait_for(lock, std::chrono::seconds(seconds), [&] { return !sev.empty(); });
                    const bool match = ok && sev.front().reason == r;
                    if (ok) sev.erase(sev.begin());
                    return match;
                };
                sd.runToEntry();
                CHECK(waitFor(StopReason::Step));
                sd.resume();
                if (traced) {
                    CHECK(waitFor(StopReason::Signal));
                    std::this_thread::sleep_for(std::chrono::milliseconds(300)); // un arrêt, comme devant un point d'arrêt
                    const auto t0 = std::chrono::steady_clock::now();
                    sd.trace(5'000'000, true); // sans entrer dans les appels (Clock::now, raise)
                    CHECK(waitFor(StopReason::Signal, 60)); // SIGUSR2, après la boucle : la trace s'arrête
                    pr.traceMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
                    sd.resume();
                }
                const bool exited = waitFor(StopReason::Exited);
                CHECK(exited);
                if (!exited) {
                    sd.detach();
                    ::kill(static_cast<pid_t>(spid), SIGKILL);
                }
                int st = 0;
                ::waitpid(static_cast<pid_t>(spid), &st, exited ? WNOHANG : 0);
                std::ifstream f(out);
                std::string line;
                std::getline(f, line);
                ::unlink(out.c_str());
                std::sscanf(line.c_str(), "vdso=%lld loop_us=%lld loop_tsc=%lld thread_tsc=%lld sleep_us=%lld wait_us=%lld until_us=%lld",
                            &pr.vdso, &pr.loopUs, &pr.loopTsc, &pr.threadTsc, &pr.sleepUs, &pr.waitUs, &pr.untilUs);
                std::cout << "     " << (hide ? "caché" : "normal") << (traced ? ", tracé (" + std::to_string(pr.traceMs) + " ms réelles)" : "")
                          << " : " << line << "\n";
                return pr;
            };
            // Constantes connues : FNV-1a, djb2 et la table CRC32 de la sonde, vues par l'analyse.
            {
                CHECK(std::string(knownImmediate(0x811C9DC5, "mov")) == "FNV-1a : base (32 bits)");
                CHECK(knownImmediate(0xFFFFFFFF811C9DC5ull, "xor") && !knownImmediate(0x1505, "add") && !knownImmediate(42, "mov"));
                Process kp;
                DebugSession kd(kp);
                std::string kerr;
                ::setenv("TIMEPROBE_OUT", "/dev/null", 1);
                const uint32_t kpid = kd.launch(argv[3], {}, &kerr);
                CHECK(kpid != 0 && kp.open(kpid));
                if (kpid && kp.isOpen()) {
                    SymbolTable ksyms(kp);
                    const auto kmod = kp.mainModule();
                    const auto kan = kmod ? analyzeModule(kp, &ksyms, *kmod) : nullptr;
                    CHECK(kan != nullptr);
                    std::set<std::string> found;
                    bool crcData = false;
                    int crcTables = 0; // une seule : la page de fichier projetée deux fois ne compte pas double
                    if (kan)
                        for (const KnownConstant& c : kan->constants) {
                            found.insert(c.name);
                            if (c.name == "CRC32 : table") {
                                ++crcTables;
                                crcData = c.data && ksyms.addressOf("kCrcTable") == std::optional<uint64_t>(c.address);
                            }
                        }
                    CHECK(found.count("FNV-1a : base (32 bits)") && found.count("FNV-1a : nombre premier (32 bits)") &&
                          found.count("djb2 : valeur initiale 5381") && crcData && crcTables == 1);
                    std::cout << "     constantes connues de timeprobe : " << found.size() << "\n";
                    kd.detach();
                    ::kill(static_cast<pid_t>(kpid), SIGKILL);
                    int st = 0;
                    ::waitpid(static_cast<pid_t>(kpid), &st, 0);
                }
            }
            auto about50ms = [](long long us) { return us >= 45'000 && us < 150'000; };
            const Probe plain = probe(false, false);
            CHECK(!plain.hidden && plain.vdso == 1 && plain.loopUs >= 0 && about50ms(plain.sleepUs));
            // Sans trace : le programme ne voit pas le coût des arrêts internes, et ses attentes durent ce qu'elles doivent.
            const Probe free = probe(true, false);
            CHECK(free.hidden && free.vdso == 0);
            CHECK(free.loopUs >= 0 && free.loopUs < 5'000 && free.loopTsc > 0 && free.loopTsc < 20'000'000 && free.threadTsc < 1'000'000);
            CHECK(about50ms(free.sleepUs) && about50ms(free.waitUs) && about50ms(free.untilUs));
            // Boucle tracée pas à pas : visible sans le temps caché, invisible avec.
            const Probe slow = probe(false, true);
            CHECK(slow.traceMs > 100 && slow.loopUs > slow.traceMs * 500);
            const Probe traced = probe(true, true);
            CHECK(traced.hidden && traced.traceMs > 100 && traced.loopUs >= 0 && traced.loopUs < 5'000 && traced.loopTsc < 20'000'000);
            CHECK(about50ms(traced.sleepUs) && about50ms(traced.waitUs) && about50ms(traced.untilUs));
        }

        std::cout << "  -- programme compressé (UPX) : image en mémoire, point d'entrée d'origine, dump ELF\n";
        if (argc < 5) {
            std::cout << "  SAUTÉ : testgame.upx absent (upx non installé)\n";
        } else {
            std::mutex m;
            std::condition_variable cv;
            std::vector<StopEvent> uev;
            Process up;
            DebugSession ud(up);
            ud.setListener([&](const StopEvent& ev) {
                std::lock_guard lock(m);
                uev.push_back(ev);
                cv.notify_all();
            });
            auto next = [&]() -> std::optional<StopEvent> {
                std::unique_lock lock(m);
                if (!cv.wait_for(lock, std::chrono::seconds(20), [&] { return !uev.empty(); })) return std::nullopt;
                StopEvent ev = uev.front();
                uev.erase(uev.begin());
                return ev;
            };
            std::string uerr;
            const uint32_t upid = ud.launch(argv[4], {}, &uerr);
            CHECK(upid != 0);
            if (upid) {
                CHECK(up.open(upid));
                ud.runToEntry();
                auto atStub = next();
                CHECK(atStub && atStub->reason == StopReason::Step);
                auto before = up.mainModule();
                CHECK(before && !before->path.empty()); // encore le fichier compressé
                ud.runToUnpacked();
                auto atEntry = next();
                CHECK(atEntry && atEntry->reason == StopReason::Step && !atEntry->message.empty());
                auto image = up.mainModule();
                CHECK(image && image->path.empty() && image->name.find(".mem") != std::string::npos);
                // Point d'entrée et code : ceux du fichier d'origine (argv[1], non compressé).
                std::ifstream orig(argv[1], std::ios::binary);
                std::vector<char> ob((std::istreambuf_iterator<char>(orig)), std::istreambuf_iterator<char>());
                uint64_t entry = 0;
                if (ob.size() > 64) std::memcpy(&entry, ob.data() + 24, 8);
                CHECK(image && atEntry && entry && atEntry->address == image->base + entry);
                CHECK(ud.breakpoints().empty()); // le point d'arrêt interne a disparu
                // Analyse de l'image : son point d'entrée est une fonction nommée _start.
                if (image && atEntry) {
                    SymbolTable usyms(up);
                    const auto uan = analyzeModule(up, &usyms, *image);
                    const AnalyzedFunction* start = uan ? uan->functionAt(atEntry->address) : nullptr;
                    CHECK(start && start->start == atEntry->address && start->shortName == "_start");
                    // Sans symboles, les fonctions jamais appelées directement sont découpées aux débuts probables :
                    // register_tm_clones (atteinte par le « jmp » de frame_dummy) et frame_dummy (.init_array).
                    // Leurs adresses viennent des symboles du fichier d'origine (nm), relatives à _start.
                    std::map<std::string, uint64_t> nm;
                    if (FILE* p = ::popen((std::string("nm '") + argv[1] + "' 2>/dev/null").c_str(), "r")) {
                        char line[512], name[256], type;
                        unsigned long long value;
                        while (std::fgets(line, sizeof line, p))
                            if (std::sscanf(line, "%llx %c %255s", &value, &type, name) == 3) nm[name] = value;
                        ::pclose(p);
                    }
                    if (uan && nm.count("_start") && nm.count("register_tm_clones") && nm.count("frame_dummy")) {
                        for (const char* name : {"register_tm_clones", "frame_dummy"}) {
                            const uint64_t at = atEntry->address + (nm[name] - nm["_start"]);
                            const AnalyzedFunction* f = uan->functionAt(at);
                            CHECK(f && f->start == at && f->size < 0x80);
                        }
                        // main reste entière : aucun de ses blocs n'est pris pour une fonction.
                        const AnalyzedFunction* m = uan->functionAt(atEntry->address + (nm["main"] - nm["_start"]));
                        CHECK(m && m->start == atEntry->address + (nm["main"] - nm["_start"]) && m->size >= 400);
                        // Étiquette dans une fonction sans symbole : elle s'arrête à la fin trouvée par l'analyse.
                        if (m) {
                            const uint64_t label = m->start + 0x10, end = m->start + m->size;
                            usyms.setUserLabels({{label, "lab"}});
                            CHECK(usyms.lookup(end) && usyms.lookup(end)->start == label); // avant l'analyse : 64 Kio
                            usyms.setFunctionRanges(image->base, uan->functionRanges());
                            const auto last = usyms.lookup(end - 1);
                            CHECK(last && last->name == "lab" && last->offset == end - 1 - label);
                            const auto after = usyms.lookup(end);
                            CHECK(!after || after->start != label);
                            usyms.setUserLabels({});
                        }
                    }
                }
                // Trace depuis _start : octets de chaque instruction et accès mémoire (pop rsi lit argc, push rax écrit rax).
                ud.trace(12, false);
                auto traced = next();
                CHECK(traced && traced->reason == StopReason::Trace);
                bool popOk = false, pushOk = false;
                const auto tlog = ud.traceLog();
                for (const TraceEntry& e : tlog) {
                    if (e.length == 1 && e.bytes[0] == 0x5E) popOk = e.memSize == 8 && !e.memWrite && e.memBefore == 1 && e.memAddress == e.regs.rsp;
                    if (e.length == 1 && e.bytes[0] == 0x50)
                        pushOk = e.memSize == 8 && e.memWrite && e.memDone && e.memAfter == e.regs.rax && e.memAddress == e.regs.rsp - 8;
                }
                CHECK(tlog.size() == 12 && popOk && pushOk);
                const std::string dump = "/tmp/dollydbg_dump_" + std::to_string(getpid()) + ".elf";
                std::string derr;
                const uint64_t n = image ? dumpElfImage(up, *image, dump, &derr) : 0;
                CHECK(n > 0);
                std::ifstream df(dump, std::ios::binary);
                std::vector<char> db((std::istreambuf_iterator<char>(df)), std::istreambuf_iterator<char>());
                // Segment exécutable identique à l'original.
                bool sameCode = false;
                uint64_t phoff = 0;
                uint16_t phnum = 0;
                if (ob.size() > 64) std::memcpy(&phoff, ob.data() + 32, 8), std::memcpy(&phnum, ob.data() + 56, 2);
                for (uint16_t i = 0; i < phnum && phoff + (i + 1) * 56ull <= ob.size(); ++i) {
                    uint32_t type = 0, flags = 0;
                    uint64_t off = 0, filesz = 0;
                    const char* p = ob.data() + phoff + i * 56ull;
                    std::memcpy(&type, p, 4), std::memcpy(&flags, p + 4, 4), std::memcpy(&off, p + 8, 8), std::memcpy(&filesz, p + 32, 8);
                    if (type == 1 && (flags & 1) && off + filesz <= ob.size() && off + filesz <= db.size())
                        sameCode = filesz > 0 && std::memcmp(ob.data() + off, db.data() + off, filesz) == 0;
                }
                CHECK(sameCode);
                std::cout << "     " << (image ? image->name : "?") << " : dump de " << n << " octets, code identique à l'original\n";
                ud.detach();
                ::kill(static_cast<pid_t>(upid), SIGKILL);
                int st = 0;
                ::waitpid(static_cast<pid_t>(upid), &st, 0);
                // Le dump se relance comme le programme d'origine.
                ::chmod(dump.c_str(), 0700);
                const pid_t c = ::fork();
                if (c == 0) {
                    ::close(1);
                    ::execl(dump.c_str(), dump.c_str(), "--fast", nullptr);
                    ::_exit(127);
                }
                sleepMs(700);
                CHECK(c > 0 && ::waitpid(c, &st, WNOHANG) == 0); // toujours en vie
                if (c > 0) {
                    ::kill(c, SIGKILL);
                    ::waitpid(c, &st, 0);
                }
                ::unlink(dump.c_str());
            }
        }
    } else {
        std::cout << "  SAUTÉ débogueur : Capstone absent\n";
    }

    std::cout << "== Speedhack\n";
    if (speedhackLibraryPath().empty()) {
        std::cout << "  SAUTÉ : libcmspeed.so absente\n";
    } else {
        std::string serr;
        CHECK(!speedhackLoaded(proc));
        CHECK(speedhackSet(proc, 4.0, &serr));
        if (!serr.empty()) std::cout << "     " << serr << "\n";
        CHECK(speedhackLoaded(proc) && speedhackGet(proc) == 4.0);
        // Temps vu par le jeu : clock_gettime(CLOCK_MONOTONIC) appelé dans le jeu lui-même.
        std::optional<uint64_t> cg;
        for (auto& m : proc.modules(true))
            if (m.name.rfind("libc.so", 0) == 0) cg = findElfExport(m.path, m.base, "clock_gettime");
        auto buf = proc.allocate(4096);
        CHECK(cg && buf);
        auto gameNow = [&]() -> double {
            if (!cg || !buf || !proc.callFunction(*cg, {1 /* CLOCK_MONOTONIC */, *buf, 0, 0, 0, 0}, &serr)) return -1;
            int64_t ts[2] = {};
            proc.read(*buf, ts, sizeof ts);
            return static_cast<double>(ts[0]) + static_cast<double>(ts[1]) * 1e-9;
        };
        const double t0 = gameNow();
        sleepMs(500);
        const double t1 = gameNow();
        std::cout << "     ×4 : 0,5 s réelle → " << (t1 - t0) << " s pour le jeu\n";
        CHECK(t0 > 0 && t1 - t0 > 1.6 && t1 - t0 < 2.6);
        CHECK(speedhackSet(proc, 1.0, &serr));
        const double t2 = gameNow();
        sleepMs(500);
        const double t3 = gameNow();
        std::cout << "     ×1 : 0,5 s réelle → " << (t3 - t2) << " s pour le jeu\n";
        CHECK(t2 >= t1 && t3 - t2 > 0.4 && t3 - t2 < 0.8); // temps continu, sans retour en arrière
        if (buf) proc.release(*buf, 4096);
        CHECK(readHealth() > 0); // le jeu tourne toujours
    }

    std::cout << "== Trainer (sérialisation)\n";
    TrainerConfig tc;
    tc.title = "Test";
    tc.processName = "testgame";
    tc.cheats.push_back({"Vie", HotKey::F1, TrainerAction::ToggleFreeze, "[[testgame+10]+28]+10", ValueType::Int32,
                         "999", false, ""});
    auto back = deserializeTrainer(serializeTrainer(tc));
    CHECK(back && back->cheats.size() == 1 && back->cheats[0].address == tc.cheats[0].address);
    tc.accent = 0xFF4FD8;
    tc.music = {'X', 'M', 0, 1, 2, 255};
    auto v2 = serializeTrainer(tc);
    back = deserializeTrainer(v2);
    CHECK(back && back->accent == 0xFF4FD8 && back->music == tc.music && back->cheats.size() == 1);
    tc.bannerW = 3;
    tc.bannerH = 2;
    tc.banner.assign(3 * 2 * 4, 0x7F);
    tc.icons.push_back({48, std::vector<uint8_t>(48 * 48 * 4, 0x11)});
    tc.icons.push_back({16, std::vector<uint8_t>(16 * 16 * 4, 0x22)}); // seule la 48 px est embarquée
    v2 = serializeTrainer(tc);
    back = deserializeTrainer(v2);
    CHECK(back && back->bannerW == 3 && back->bannerH == 2 && back->banner == tc.banner && back->music == tc.music);
    CHECK(back && back->icons.size() == 1 && back->icons[0].size == 48 && back->icons[0].bgra == tc.icons[0].bgra);
    {
        std::vector<uint8_t> notPe(4096, 0); // un ELF ou un fichier quelconque n'est pas modifié
        CHECK(patchPeIcons(notPe, tc.icons) == 0);
    }
    tc.banner.clear();
    tc.bannerW = tc.bannerH = 0;
    tc.icons.clear();
    v2 = serializeTrainer(tc);
    v2.pop_back(); // charge utile tronquée : refusée
    CHECK(!deserializeTrainer(v2));
    {
        // Les trainers au format v1 (sans musique ni couleur) restent lisibles.
        auto v1 = serializeTrainer(TrainerConfig{"Ancien", "jeu", "", tc.cheats});
        v1.resize(v1.size() - 8 - 9); // retire les champs v3 (9 octets) puis v2 (8 octets)
        v1[0] = 1;
        back = deserializeTrainer(v1);
        CHECK(back && back->title == "Ancien" && back->cheats.size() == 1 && back->music.empty());
    }

    std::cout << "== Écriture\n";
    int32_t v = 4242;
    CHECK(proc.write(healthAddr, &v, 4));
    CHECK(readHealth() == 4242 || readHealth() == 4242 - 7);

    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
    std::cout << (failures ? "\nÉCHECS : " + std::to_string(failures) + "\n" : "\nTous les tests sont passés.\n");
    return failures ? 1 : 0;
}
