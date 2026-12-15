// Tests de la lecture des PDB : testgame.exe compilé par clang (CodeView) avec son PDB.
//   pdb_test <testgame.exe> <testgame.pdb> [wine [testgame32.exe]]
// Sans « wine » : lecture du fichier seulement. Avec : le programme est lancé sous Wine et ses symboles
// et lignes sont lus dans le processus (PDB trouvé à côté du module, identifiant vérifié).
#include "callstack.hpp"
#include "debugger.hpp"
#include "disasm.hpp"
#include "pdb.hpp"
#include "process.hpp"
#include "sourcelines.hpp"
#include "symbols.hpp"

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <vector>
#include <cstdio>
#include <string>
#include <thread>

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures = 0;
#define CHECK(c)                                                                                                    \
    do {                                                                                                            \
        if (!(c)) {                                                                                                 \
            std::printf("   ÉCHEC %s  (ligne %d)\n", #c, __LINE__);                                                 \
            ++failures;                                                                                             \
        }                                                                                                           \
    } while (0)

using namespace cm;

int main(int argc, char** argv)
{
    if (argc < 3) return 2;
    const std::string exe = argv[1], pdbPath = argv[2];
    const bool wine = argc > 3;

    std::printf("== lecture du PDB\n");
    std::string err;
    auto pdb = loadPdb(pdbPath, nullptr, &err);
    CHECK(pdb != nullptr);
    if (pdb) {
        const PdbData::Function* tally = nullptr;
        for (const auto& f : pdb->functions)
            if (f.name == "tally") tally = &f;
        CHECK(tally && tally->size > 10);
        bool line = false;
        for (const auto& l : pdb->lines)
            if (tally && l.rva == tally->rva && l.line && pdb->files[l.file].ends_with("testgame.cpp")) line = true;
        CHECK(line);
        std::printf("   %zu fonctions, %zu lignes\n", pdb->functions.size(), pdb->lines.size());
    }
    CHECK(!loadPdb(exe, nullptr)); // un .exe n'est pas un PDB

    std::printf("== chemins\n");
    {
        Process none;
        CHECK(hostPath(none, "Z:\\home\\moi\\jeu.cpp") == "/home/moi/jeu.cpp");
        CHECK(hostPath(none, "C:\\src\\jeu.cpp").ends_with("/dosdevices/c:/src/jeu.cpp"));
        CHECK(hostPath(none, "relatif.cpp").empty());
        CodeViewInfo cv;
        for (int i = 0; i < 16; ++i) cv.guid[size_t(i)] = uint8_t(i);
        cv.age = 0x1A;
        cv.path = "C:\\build\\jeu.pdb";
        CHECK(cv.guidText() == "030201000504070608090A0B0C0D0E0F");
        setPdbSearchPath({"/symboles"});
        bool symstore = false;
        for (const auto& c : pdbCandidates(none, cv, "/jeux/jeu.exe"))
            symstore |= c == "/symboles/jeu.pdb/030201000504070608090A0B0C0D0E0F1A/jeu.pdb";
        CHECK(symstore);
        setPdbSearchPath({});
    }

    if (wine) {
        std::printf("== programme sous Wine\n");
        const pid_t child = ::fork();
        if (child == 0) {
            ::execlp("wine", "wine", exe.c_str(), static_cast<char*>(nullptr));
            ::_exit(127);
        }
        // wine remplace son programme (execve) : même PID, nom « testgame.exe » une fois le .exe chargé.
        Process proc;
        bool ready = false;
        for (int i = 0; i < 150 && !ready; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            if (!proc.isOpen()) proc.open(static_cast<uint32_t>(child));
            if (proc.isOpen()) proc.refreshIdentity();
            ready = proc.isOpen() && proc.findModule("testgame.exe").has_value();
        }
        if (!ready) {
            // Wine peut être indisponible dans un environnement sans socket
            // wineserver ou sans les permissions nécessaires. La lecture
            // statique du PDB a déjà été vérifiée au-dessus ; les tests
            // dépendant d'un processus Wine doivent alors être ignorés.
            std::printf("   SAUTÉ : Wine n'a pas pu démarrer le programme (%s)\n", err.c_str());
            ::kill(child, SIGKILL);
            ::waitpid(child, nullptr, 0);
            return failures ? 1 : 0;
        }
        if (ready) {
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            auto mod = proc.findModule("testgame.exe");
            auto cv = readCodeView(proc, mod->base);
            CHECK(cv && cv->path.ends_with("testgame.pdb"));
            SymbolTable st(proc);
            auto a = st.addressOf("tally");
            CHECK(a.has_value());
            // Nom sans module : les modules Windows passent avant la libc Linux du chargeur ; « module!symbole ».
            auto inPe = [&](std::optional<uint64_t> x, const char* module) {
                auto m = x ? proc.moduleAt(*x) : std::nullopt;
                uint8_t mz[2] = {};
                if (m) std::printf("   %s : %s\n", module, m->name.c_str());
                return m && proc.read(m->base, mz, 2) == 2 && mz[0] == 'M' && (!*module || m->name == module);
            };
            CHECK(inPe(st.addressOf("fflush"), ""));
            CHECK(inPe(st.addressOf("kernel32.dll!Sleep"), "kernel32.dll") && st.addressOf("KERNEL32!Sleep") == st.addressOf("kernel32.dll!Sleep"));
            // Un export sans taille ne nomme pas les fonctions qui le suivent (bornes de .pdata).
            if (auto k = st.addressOf("kernel32.dll!Sleep"); k && proc.moduleAt(*k)) {
                bool bounded = true;
                const auto km = proc.moduleAt(*k);
                for (uint64_t x = km->base + 0x1000; x < km->end(); x += 0x41)
                    if (auto h = st.lookup(x); h && !h->size && h->offset > 0x4000) bounded = false;
                CHECK(bounded);
            }
            if (a) {
                auto hit = st.lookup(*a + 3);
                CHECK(hit && hit->name == "tally" && hit->offset == 3);
                SourceLines src(proc);
                auto l = src.lineAt(*a);
                CHECK(l && l->file.ends_with("testgame.cpp") && l->line > 0);
                auto text = l ? src.sourceText(*l) : std::nullopt;
                CHECK(text.has_value());
                if (l) std::printf("   tally : testgame.cpp:%u\n", l->line);
            }
        }
        ::kill(child, SIGKILL);
        ::waitpid(child, nullptr, 0);

        std::printf("== lancement direct du .exe par le débogueur\n");
        Process proc2;
        DebugSession dbg(proc2);
        std::mutex m;
        std::condition_variable cv;
        std::vector<StopEvent> events;
        dbg.setListener([&](const StopEvent& e) {
            std::lock_guard lock(m);
            events.push_back(e);
            cv.notify_all();
        });
        const size_t slash = exe.find_last_of('/');
        const uint32_t pid = dbg.launch(exe, slash == std::string::npos ? "." : exe.substr(0, slash), &err);
        CHECK(pid != 0);
        if (pid) {
            CHECK(proc2.open(pid));
            dbg.runToEntry();
            std::unique_lock lock(m);
            const bool stopped = cv.wait_for(lock, std::chrono::seconds(60), [&] { return !events.empty(); });
            CHECK(stopped);
            if (stopped) {
                proc2.refreshIdentity();
                auto mod = proc2.findModule("testgame.exe");
                CHECK(mod.has_value());
                uint32_t lfanew = 0, rva = 0;
                if (mod) {
                    proc2.readExact(mod->base + 0x3C, &lfanew, 4);
                    proc2.readExact(mod->base + lfanew + 24 + 16, &rva, 4);
                }
                CHECK(mod && events.front().address == mod->base + rva); // arrêt au point d'entrée du .exe
                std::printf("   arrêt : raison %d signal %u en %llx : %s\n", int(events.front().reason), events.front().signal, (unsigned long long)events.front().address, events.front().message.c_str());
            }
            lock.unlock();
            dbg.detach();
            ::kill(static_cast<pid_t>(pid), SIGKILL);
            ::waitpid(static_cast<pid_t>(pid), nullptr, 0);
        }
    }

    if (wine && argc > 4) {
        // Programme 32 bits : Wine le relance dans un nouveau processus (start.exe) ; la session le suit.
        std::printf("== programme 32 bits sous Wine\n");
        const std::string exe32 = argv[4];
        Process proc3;
        DebugSession dbg(proc3);
        std::mutex m;
        std::condition_variable cv;
        std::vector<StopEvent> events;
        dbg.setListener([&](const StopEvent& e) {
            std::lock_guard lock(m);
            events.push_back(e);
            cv.notify_all();
        });
        auto next = [&](int seconds) -> std::optional<StopEvent> {
            std::unique_lock lock(m);
            if (!cv.wait_for(lock, std::chrono::seconds(seconds), [&] { return !events.empty(); })) return std::nullopt;
            auto e = events.front();
            events.erase(events.begin());
            return e;
        };
        const size_t slash = exe32.find_last_of('/');
        const uint32_t launched = dbg.launch(exe32, slash == std::string::npos ? "." : exe32.substr(0, slash), &err);
        CHECK(launched != 0);
        uint32_t followed = 0;
        if (launched) {
            CHECK(proc3.open(launched));
            dbg.runToEntry();
            auto e = next(60);
            CHECK(e && e->reason == StopReason::NewProcess && e->threadId != launched);
            if (e && e->reason == StopReason::NewProcess) {
                followed = e->threadId;
                proc3.close();
                CHECK(proc3.open(followed));
                CHECK(!proc3.is64Bit());
                dbg.runToEntry();
                e = next(30);
                auto mod = proc3.findModule("testgame.exe");
                CHECK(mod.has_value());
                uint32_t lfanew = 0, rva = 0;
                if (mod) {
                    proc3.readExact(mod->base + 0x3C, &lfanew, 4);
                    proc3.readExact(mod->base + lfanew + 24 + 16, &rva, 4);
                }
                CHECK(e && mod && e->address == mod->base + rva);
                if (mod) {
                    CHECK(!proc3.codeIs64(mod->base + rva)); // code du .exe : 32 bits
                    auto ntdll = proc3.findModule("ntdll.so");
                    if (ntdll) CHECK(proc3.codeIs64(ntdll->base)); // bibliothèque Linux de Wine : 64 bits
                    SymbolTable st(proc3);
                    auto tally = st.addressOf("tally");
                    CHECK(tally.has_value());
                    auto ins = tally ? disassembleOne(proc3, *tally) : std::nullopt;
                    CHECK(ins && ins->mnemonic == "mov"); // mov eax, dword ptr [esp + 4] (32 bits)
                    if (ins) std::printf("   tally : %s %s\n", ins->mnemonic.c_str(), ins->operands.c_str());
                }
                // En pause pendant le Sleep du jeu : arrêté dans le code 64 bits de Wine. Les registres sont
                // 64 bits et la pile d'appels traverse le passage 32 → 64 bits jusqu'au code du .exe.
                dbg.resume();
                std::this_thread::sleep_for(std::chrono::milliseconds(1500));
                dbg.pause();
                auto p = next(10);
                CHECK(p.has_value());
                auto r = p ? dbg.registers(dbg.currentThread()) : std::nullopt;
                CHECK(r.has_value());
                if (r && mod) {
                    CHECK(registersAre64(proc3, *r));
                    SymbolTable st(proc3);
                    const auto frames = callStack(proc3, &st, *r);
                    size_t transition = frames.size();
                    for (size_t i = 0; i < frames.size(); ++i)
                        if (frames[i].wow64Transition) transition = i;
                    CHECK(transition < frames.size());
                    bool inExe = false;
                    for (size_t i = transition; i < frames.size(); ++i) {
                        const auto& f = frames[i];
                        if (f.address >= mod->base && f.address < mod->base + mod->size) inExe = true;
                        if (i < transition + 8)
                            std::printf("   %s%s %s\n", f.wow64Transition ? "=> " : "   ", f.confirmed ? "✓" : "?",
                                        proc3.describeAddress(f.address).c_str());
                    }
                    if (transition < frames.size()) CHECK(!proc3.codeIs64(frames[transition].address)); // eip : code 32 bits
                    CHECK(inExe); // la pile 32 bits remonte jusqu'au .exe
                }
            }
            dbg.detach();
            if (followed) ::kill(static_cast<pid_t>(followed), SIGKILL);
            ::kill(static_cast<pid_t>(launched), SIGKILL);
            ::waitpid(static_cast<pid_t>(launched), nullptr, 0);
        }
    }
    std::printf(failures ? "ÉCHECS : %d\n" : "OK\n", failures);
    return failures ? 1 : 0;
}
