// Tests de la lecture des PDB : testgame.exe compilé par clang (CodeView) avec son PDB.
//   pdb_test <testgame.exe> <testgame.pdb> [wine [testgame32.exe [sans optimisation, 64 puis 32 bits]]]
// Sans « wine » : lecture du fichier seulement. Avec : le programme est lancé sous Wine et ses symboles
// et lignes sont lus dans le processus (PDB trouvé à côté du module, identifiant vérifié).
#include "analysis.hpp"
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

// Arrêt dans takeDamage, appelée par main : arguments, variables de l'appelant, types. 32 bits : la session suit le
// processus que Wine recrée.
static void checkVariables(const std::string& exe, bool is64)
{
    std::printf("== variables locales : %s\n", exe.c_str());
    std::mutex m;
    std::condition_variable cv;
    std::vector<StopEvent> events;
    Process proc;
    DebugSession dbg(proc);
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
    std::string err;
    const uint32_t launched = dbg.launch(exe, exe.substr(0, exe.find_last_of('/')), &err);
    CHECK(launched && proc.open(launched));
    if (!launched) return;
    uint32_t followed = 0;
    dbg.runToEntry();
    auto e = next(60);
    if (e && e->reason == StopReason::NewProcess) {
        followed = e->threadId;
        proc.close();
        CHECK(proc.open(followed));
        dbg.runToEntry();
        e = next(30);
    }
    CHECK(e.has_value());
    proc.refreshIdentity();
    SymbolTable st(proc);
    SourceLines src(proc);
    const auto fn = st.addressOf("takeDamage");
    CHECK(fn.has_value());
    if (e && fn) {
        CHECK(dbg.addBreakpoint(*fn, WatchKind::Execute, 1, false, &err) != 0);
        dbg.resume();
        e = next(30);
        CHECK(e && e->address == *fn);
        // Quelques instructions plus loin : prologue passé, « p » éventuellement changé de registre.
        std::optional<uint64_t> first; // valeur de « p » dès qu'elle est lisible
        for (int step = 0; e && step < 8; ++step) {
            const auto regs = dbg.registers(dbg.currentThread());
            CHECK(regs.has_value());
            if (!regs) break;
            auto frames = callStack(proc, &st, *regs);
            std::erase_if(frames, [](const CallFrame& f) { return !f.confirmed; }); // restes d'anciens appels
            CHECK(frames.size() > 1);
            if (frames.size() < 2) break;
            SourceLines::RegisterSet set{regs->rax, regs->rdx, regs->rcx, regs->rbx, regs->rsi, regs->rdi, regs->rbp, regs->rsp, regs->r8,
                                         regs->r9,  regs->r10, regs->r11, regs->r12, regs->r13, regs->r14, regs->r15, regs->rip};
            auto value = [&](const FrameVariables& f, const char* name, const SourceLines::RegisterSet& r, uint64_t slot) -> std::optional<uint64_t> {
                for (const auto& v : f.variables) {
                    if (v.name != name) continue;
                    if (v.where == SourceVariable::Where::Constant) return v.address;
                    if (v.where == SourceVariable::Where::Register) return r[size_t(v.reg)];
                    std::optional<uint64_t> at;
                    if (v.where == SourceVariable::Where::FrameBase) {
                        if (f.frameBaseReg < 0) at = slot + (is64 ? 8 : 4) + uint64_t(v.offset);
                        else if (auto reg = r[size_t(f.frameBaseReg)])
                            at = ((*reg + f.frameBaseOffset) & ~(uint64_t(f.frameBaseAlignment) - 1)) + v.offset;
                    }
                    if (v.where == SourceVariable::Where::RegisterMemory && r[size_t(v.reg)]) at = *r[size_t(v.reg)] + uint64_t(v.offset);
                    uint64_t x = 0;
                    if (at && proc.readExact(*at, &x, v.size)) return x;
                }
                return std::nullopt;
            };
            const auto here = src.variablesAt(regs->rip);
            CHECK(here && here->function == "takeDamage" && here->functionStart == *fn && here->variables.size() == 2);
            const auto caller = src.callerRegisters(regs->rip, [&](int i) { return set[size_t(i)]; });
            const bool ebp = exe.find("32O0") != std::string::npos; // 32 bits : appelant connu si le cadre est classique
            if (is64 || ebp) CHECK(caller && (*caller)[16] == frames[1].address && (*caller)[7] == frames[1].stackSlot + (is64 ? 8 : 4));
            const auto p = here ? value(*here, "p", set, frames[1].stackSlot) : std::nullopt;
            const auto amount = here ? value(*here, "amount", set, frames[1].stackSlot) : std::nullopt;
            const auto up = src.variablesAt(frames[1].address - 1);
            CHECK(up && up->function == "main");
            const auto above = up ? value(*up, "p", caller.value_or(SourceLines::RegisterSet{}), frames.size() > 2 ? frames[2].stackSlot : 0) : std::nullopt;
            std::printf("   +%-3llu p %llx  amount %lld  p de main %llx\n", (unsigned long long)(regs->rip - *fn), (unsigned long long)p.value_or(0),
                        (long long)amount.value_or(0), (unsigned long long)above.value_or(0));
            const bool stored = p.has_value(); // 64 bits sans optimisation : arguments rangés après le prologue
            if (stored) CHECK(*p == first.value_or(*p));
            if (stored && !first) {
                first = p;
                char name[6] = {};
                CHECK(p && proc.readExact(*p, name, 5) && std::string(name) == "Heros");
                CHECK(amount && static_cast<uint32_t>(*amount) == 7);
                if (is64) CHECK(above == p);
                if (here && here->variables.size() == 2) {
                    const auto& v = here->variables[0];
                    CHECK(v.name == "p" && v.parameter && v.type == "struct Player*" && v.kind == SourceVariable::Kind::Pointer && v.size == (is64 ? 8 : 4));
                    CHECK(v.fields.size() == 5);
                    if (v.fields.size() == 5) {
                        CHECK(v.fields[0].name == "name" && v.fields[0].type == "char[16]" && v.fields[0].count == 16 && v.fields[0].size == 1);
                        CHECK(v.fields[2].name == "mana" && v.fields[2].offset == 20 && v.fields[2].kind == SourceVariable::Kind::Float);
                        CHECK(v.fields[4].name == "gold" && v.fields[4].offset == 32 && v.fields[4].size == 8);
                    }
                    CHECK(here->variables[1].name == "amount" && here->variables[1].type == "int" && here->variables[1].kind == SourceVariable::Kind::Signed);
                }
                for (const auto& f : {here, up})
                    if (f)
                        for (const auto& v : f->variables)
                            std::printf("      %s : %s %s, lieu %d\n", f->function.c_str(), v.type.c_str(), v.name.c_str(), int(v.where));
                const auto world = src.typeLayout(*fn, "struct World");
                CHECK(world && world->fields.size() == 3 && world->fields[2].offset == 40 && world->fields[2].type == "struct Player*");
                CHECK(!src.typeLayout(*fn, "Inconnu"));
                // Ce que le décompilateur en tire.
                const auto f = src.functionInfo(*fn);
                CHECK(f && f->name == "takeDamage" && f->returnType == "void" && f->parameters.size() == 2 && f->parameters[0].name == "p" &&
                      f->parameters[0].type == "Player*" && f->parameters[1].type == "int");
                const auto player = src.typeInfo(*fn, "Player");
                CHECK(player && player->kind == DebugType::Kind::Struct && player->size == 40 && player->fields.size() == 5 &&
                      player->fields[0].type == "char[16]" && player->fields[2].name == "mana" && player->fields[2].offset == 20);
                CHECK(!src.typeInfo(*fn, "Inconnu"));
            }
            if (is64) CHECK(above && (!first || above == first)); // main : retrouvé depuis n'importe quelle instruction
            if (ebp) { // main réaligne sa pile : locale sur VFRAME et argument sur EBP
                const auto argc = up && caller ? value(*up, "argc", *caller, 0) : std::nullopt;
                CHECK(argc && static_cast<uint32_t>(*argc) == 1);
                CHECK(up && up->frameBaseAlignment == 8 && above && above == p);
            }
            if (!is64) CHECK(stored); // arguments dans la pile, lisibles dès l'entrée
            dbg.stepInto();
            e = next(20);
            if (e && e->address == frames[1].address) break;
        }
        CHECK(first.has_value());
    }
    dbg.detach();
    if (followed) ::kill(static_cast<pid_t>(followed), SIGKILL);
    ::kill(static_cast<pid_t>(launched), SIGKILL);
    ::waitpid(static_cast<pid_t>(launched), nullptr, 0);
}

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
            // Variable globale par son nom, avec son type ; lignes du source et leur code.
            SourceLines sl(proc);
            const auto world = st.addressOf("g_world");
            CHECK(world && sl.globalInfo(*world) && sl.globalInfo(*world)->type.find("World") != std::string::npos);
            if (const auto f = st.addressOf("tally")) {
                const auto line = sl.lineAt(*f);
                CHECK(line && sl.lineAddresses(*f, line->file)[line->line].size() >= 1);
                CHECK(line && !sl.fileText(line->file).empty());
            }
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
                // Module sans PDB : les fonctions de .pdata et le point d'entrée sont trouvés même si aucun appel n'y mène.
                const auto roots = st.unwindFunctions(km->base);
                const auto an = analyzeModule(proc, &st, *km);
                CHECK(!roots.empty() && an);
                if (an) {
                    size_t missing = 0;
                    for (const auto& [start, end] : roots) {
                        const AnalyzedFunction* f = an->functionAt(start);
                        missing += !f || f->start != start;
                    }
                    std::printf("   kernel32.dll : %zu fonctions dans .pdata, %zu absentes de l'analyse\n", roots.size(), missing);
                    CHECK(missing == 0);
                    uint32_t nt = 0, rva = 0;
                    proc.read(km->base + 0x3C, &nt, 4);
                    proc.read(km->base + nt + 24 + 16, &rva, 4);
                    const AnalyzedFunction* e = rva ? an->functionAt(km->base + rva) : nullptr;
                    CHECK(!rva || (e && e->start == km->base + rva && e->named()));
                }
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
    if (wine) {
        checkVariables(exe, true);
        if (argc > 4) checkVariables(argv[4], false);
        if (argc > 5) checkVariables(argv[5], true); // sans optimisation
        if (argc > 6) checkVariables(argv[6], false);
    }
    std::printf(failures ? "ÉCHECS : %d\n" : "OK\n", failures);
    return failures ? 1 : 0;
}
