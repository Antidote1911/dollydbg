// Tests de la lecture des PDB : testgame.exe compilé par clang (CodeView) avec son PDB.
//   pdb_test <testgame.exe> <testgame.pdb> [wine]
// Sans « wine » : lecture du fichier seulement. Avec : le programme est lancé sous Wine et ses symboles
// et lignes sont lus dans le processus (PDB trouvé à côté du module, identifiant vérifié).
#include "debugger.hpp"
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
        CHECK(ready);
        if (ready) {
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            auto mod = proc.findModule("testgame.exe");
            auto cv = readCodeView(proc, mod->base);
            CHECK(cv && cv->path.ends_with("testgame.pdb"));
            SymbolTable st(proc);
            auto a = st.addressOf("tally");
            CHECK(a.has_value());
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
    std::printf(failures ? "ÉCHECS : %d\n" : "OK\n", failures);
    return failures ? 1 : 0;
}
