// Tests du Labo : clones du programme arrêté, isolement, et les quatre questions.
#include "analysis.hpp"
#include "debugger.hpp"
#include "disasm.hpp"
#include "lab.hpp"
#include "symbols.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <map>
#include <mutex>
#include <sys/syscall.h>

using namespace cm;

static int failures = 0;
#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            std::printf("ÉCHEC %s:%d : %s\n", __FILE__, __LINE__, #cond);                                             \
            ++failures;                                                                                                \
        }                                                                                                              \
    } while (0)

static std::vector<uint8_t> text(const char* s) { return {s, s + std::strlen(s)}; }

// Processus dont le parent est 'pid'.
static int childrenOf(uint32_t pid)
{
    int n = 0;
    DIR* dir = ::opendir("/proc");
    while (auto* e = dir ? ::readdir(dir) : nullptr) {
        std::ifstream f(std::string("/proc/") + e->d_name + "/stat");
        std::string line;
        if (!std::getline(f, line)) continue;
        unsigned parent = 0;
        char state = 0;
        if (const auto p = line.rfind(')'); p != std::string::npos && std::sscanf(line.c_str() + p + 1, " %c %u", &state, &parent) == 2) n += parent == pid;
    }
    if (dir) ::closedir(dir);
    return n;
}

static void testFormulas()
{
    std::printf("== formules (sans programme)\n");
    auto law = [](int n, auto f, std::vector<uint64_t> hints = {}) {
        const auto r = findFormula(n, [&](const std::vector<uint64_t>& a) { return std::optional<uint64_t>(f(a)); }, hints);
        return r ? r->text : std::string("(échec)");
    };
    using V = const std::vector<uint64_t>&;
    auto expect = [&](const std::string& got, const std::string& want) {
        if (got != want) {
            std::printf("ÉCHEC formule : « %s » au lieu de « %s »\n", got.c_str(), want.c_str());
            ++failures;
        }
    };
    expect(law(2, [](V a) { return a[0] + a[1]; }), "x + y");
    expect(law(2, [](V a) { return 125 * a[0] - a[1]; }), "0x7D * x - y");
    expect(law(1, [](V) { return uint64_t(5); }), "5");
    expect(law(2, [](V a) { return a[0] ^ a[1]; }), "x ^ y");
    expect(law(1, [](V a) { return uint64_t(uint32_t(a[0]) << 5 | uint32_t(a[0]) >> 27); }, {5}), "rol(x, 5)");
    expect(law(2, [](V a) { return uint64_t(a[0] < a[1]); }), "x < y");
    expect(law(3, [](V a) { return (a[0] & a[1]) | (~a[0] & a[2]); }).empty() ? "" : "ok", "ok");
    expect(law(1, [](V a) { uint64_t x = a[0]; for (int i = 0; i < 3; ++i) { x ^= x >> 31; x *= 0x7FB5D329728EA185ull; } return x; }), "");
}

int main(int argc, char** argv)
{
    testFormulas();
    if (argc < 2) return failures != 0;

    Process proc;
    DebugSession dbg(proc);
    std::mutex m;
    std::condition_variable cv;
    std::vector<StopEvent> events;
    dbg.setListener([&](const StopEvent& e) {
        std::lock_guard lock(m);
        events.push_back(e);
        cv.notify_all();
    });
    auto wait = [&]() -> std::optional<StopEvent> {
        std::unique_lock lock(m);
        if (!cv.wait_for(lock, std::chrono::seconds(10), [&] { return !events.empty(); })) return std::nullopt;
        auto e = events.front();
        events.erase(events.begin());
        return e;
    };
    std::string err;
    const uint32_t pid = dbg.launch(argv[1], {}, &err);
    CHECK(pid && proc.open(pid));
    if (!pid) return 1;
    dbg.runToEntry();
    CHECK(wait());
    SymbolTable symbols(proc);
    auto at = [&](const char* name) {
        const auto a = symbols.addressOf(name);
        CHECK(a);
        return a.value_or(0);
    };
    const uint64_t ready = at("ready"), fnv = at("fnv1a"), upper = at("upper"), encode = at("encode"), check = at("check");
    // Point d'arrêt logiciel dans une fonction étudiée : les doubles ne doivent pas le voir.
    CHECK(dbg.addBreakpoint(fnv, WatchKind::Execute, 1, false, &err));
    std::printf("== influence depuis l'arrêt\n");
    dbg.runTo(check);
    auto stop = wait();
    CHECK(stop && stop->address == check);
    if (auto lab = Lab::create(dbg, &err)) {
        const auto regs = dbg.registers(dbg.currentThread());
        uint64_t back = 0;
        CHECK(regs && proc.read(regs->rsp, &back, 8));
        LabRun run;
        run.until = back;
        CHECK(lab->run(run).end == LabEnd::Returned); // sans trace : int3 à l'arrivée
        const auto map = labInfluence(*lab, run, regs->rdi, 6);
        CHECK(map && map->base.end == LabEnd::Returned && static_cast<int>(map->base.result) == 0 && map->bytes[3].readAt >= check && map->bytes[3].effectAt);
        // Et si… ? L'entrée changée en mémoire, puis le pointeur lui-même.
        run.writes = {{regs->rdi, text("Labo!7")}};
        CHECK(static_cast<int>(lab->run(run).result) == 1);
        run.writes = {{lab->input(), text("Labo!7")}};
        CHECK(static_cast<int>(lab->run(run).result) == 0);
        run.registers = {{uint8_t(5), lab->input()}}; // rdi
        CHECK(static_cast<int>(lab->run(run).result) == 1);
        run.registers = {{uint8_t(5), 0x10}};
        const auto bad = lab->run(run);
        CHECK(bad.end == LabEnd::Crashed && bad.fault >= 0x10 && bad.fault < 0x20 && bad.pc);
    } else {
        CHECK(!"clone à l'entrée de check()");
    }
    std::printf("== et si… ?\n");
    const uint64_t unlock = at("unlock"), unlocked = at("unlocked");
    dbg.runTo(unlock);
    stop = wait();
    CHECK(stop && stop->address == unlock);
    if (auto lab = Lab::create(dbg, &err)) {
        const auto regs = dbg.registers(dbg.currentThread());
        uint64_t back = 0;
        CHECK(regs && proc.read(regs->rsp, &back, 8));
        const uint64_t end = unlock + 0x200;
        LabRun run;
        run.until = back;
        run.changes = true;
        run.limits.milliseconds = 2000;
        // Rien de changé : le mot déchiffré reste dans la pile rendue, sans y compter comme une différence.
        auto has = [](const std::vector<LabText>& texts, const char* what) {
            return std::any_of(texts.begin(), texts.end(), [&](const LabText& t) { return t.text.find(what) != std::string::npos; });
        };
        auto w = labWhatIf(*lab, run, unlock, end);
        CHECK(w && w->without.end == LabEnd::Returned && w->without.pc == back && w->with.end == LabEnd::Lost && !w->branchAt);
        CHECK(w && has(labTexts(w->without), "sesame42") && !w->without.pagesCut);
        CHECK(w && labDifferences({}, w->without).empty());
        // Le bon mot : autre branche, variable globale écrite, puis arrêt avant l'appel système. L'écriture demandée n'est pas listée.
        run.writes = {{regs->rdi, text("sesame42")}};
        w = labWhatIf(*lab, run, unlock, end);
        CHECK(w && w->with.end == LabEnd::Blocked && w->with.syscallName == "write");
        CHECK(w && w->branchAt > unlock && w->branchAt < end && w->goesWith != w->goesWithout);
        if (w) {
            const auto d = labDifferences(w->without, w->with);
            CHECK(std::any_of(d.begin(), d.end(), [&](const LabDifference& x) { return x.address == unlocked && x.without[0] == 0 && x.with[0] == 1; }));
            CHECK(std::none_of(d.begin(), d.end(), [&](const LabDifference& x) { return x.address <= regs->rdi && regs->rdi < x.address + x.with.size(); }));
            // L'ancienne pile, entamée par la résolution de write(), ne donne pas de textes.
            for (const LabText& t : labTexts(w->with)) CHECK(t.text.find("labtarget") == std::string::npos);
            // Arrêt choisi sur la branche manquée : sans le changement, l'essai finit au retour de la fonction.
            run.until = w->goesWith;
            run.orUntil = back;
            const auto reached = lab->run(run);
            CHECK(reached.end == LabEnd::Returned && reached.pc == w->goesWith && reached.registers[7] < regs->rsp);
            const auto near = labWhatIf(*lab, run, unlock, end); // arrêt juste derrière le saut : il est vu quand même
            CHECK(near && near->branchAt == w->branchAt && near->goesWith == w->goesWith && near->goesWithout == w->goesWithout);
            run.writes.clear();
            CHECK(lab->run(run).pc == back);
            const auto map = labInfluence(*lab, run, regs->rdi, 8);
            CHECK(map && map->base.end == LabEnd::Returned && map->base.pc == back);
        }
    } else {
        CHECK(!"clone à l'entrée de unlock()");
    }
    dbg.runTo(ready);
    stop = wait();
    CHECK(stop && stop->address == ready);
    const auto before = dbg.registers(dbg.currentThread());

    auto lab = Lab::create(dbg, &err);
    CHECK(lab);
    if (!lab) {
        std::printf("%s\n", err.c_str());
        return 1;
    }
    auto call = [&](const char* name, std::vector<uint64_t> args, LabLimits limits = {}) {
        LabRun run;
        run.call = LabCall{at(name), std::move(args), LabAbi::SystemV};
        run.limits = limits;
        return lab->run(run);
    };

    std::printf("== isolement\n");
    CHECK(call("mba_add", {40, 2}).end == LabEnd::Returned && call("mba_add", {40, 2}).result == 42);
    auto o = call("touches_file", {ready});
    CHECK(o.end == LabEnd::Blocked && o.syscall == SYS_write && o.syscallName == "write");
    o = call("touches_legacy", {}); // SIGSEGV : noyau sans appels 32 bits
    CHECK((o.end == LabEnd::Blocked && o.syscallName == "chdir") || (o.end == LabEnd::Crashed && o.signal == SIGSEGV));
    CHECK(call("touches_shared", {99}).end == LabEnd::Shared);
    CHECK(call("touches_memory", {99}).end == LabEnd::Returned);
    o = call("crashes", {0x10});
    CHECK(o.end == LabEnd::Crashed && o.signal == SIGSEGV && o.fault == 0x10);
    CHECK(call("loops", {1}).end == LabEnd::Timeout);
    o = call("allocates", {5}, {500, 3000, 300000});
    CHECK(o.end == LabEnd::Returned && o.result == 5);
    for (bool traced : {false, true}) { // mêmes réponses en pas à pas
        LabRun run;
        run.call = LabCall{at("touches_file"), {ready}, LabAbi::SystemV};
        if (traced) run.onStep = [](const CpuRegisters&) { return true; };
        CHECK(lab->run(run).end == LabEnd::Blocked);
        run.call = LabCall{at("allocates"), {6}, LabAbi::SystemV};
        run.limits.milliseconds = 500;
        if (traced) run.onStep = [n = 0](const CpuRegisters&) mutable { return ++n < 3000; }; // puis en continu
        o = lab->run(run);
        CHECK(o.end == LabEnd::Returned && o.result == 6);
    }

    std::printf("== comparaison de deux appels\n");
    {
        LabRun a;
        a.call = LabCall{upper, {lab->input()}, LabAbi::SystemV};
        a.writes = {{lab->input(), text("bonjour")}};
        a.read = {{lab->input(), 7}};
        LabRun b = a;
        b.writes = {{lab->input(), text("Bonjour")}};
        const auto different = labCompareCalls(*lab, a, b);
        CHECK(different && different->a.end == LabEnd::Returned && different->b.end == LabEnd::Returned);
        if (different) {
            const auto& c = *different;
            CHECK(c.a.memory == c.b.memory && c.a.memory.at(0) == text("BONJOUR"));
            CHECK(c.effectAt && c.effectA != c.effectB && c.branchAt && c.goesA != c.goesB);
            CHECK(c.paths.function == upper && !c.paths.truncated && c.paths.instructions.at(upper) == 3);
            CHECK(c.paths.steps[0] > c.paths.steps[1]);
            CHECK(c.paths.edges.at({c.branchAt, c.goesA}) == 3 && c.paths.edges.at({c.branchAt, c.goesB}) == 2);
        }
        const auto same = labCompareCalls(*lab, a, a);
        CHECK(same && !same->effectAt && !same->branchAt && same->paths.steps[0] == same->paths.steps[1]);
        CHECK(!labCompareCalls(*lab, a, b, [](double) { return false; }));
        a.call = LabCall{at("touches_memory"), {21}, LabAbi::SystemV};
        CHECK(!labCompareCalls(*lab, a, b));
        a.changes = true;
        b = a;
        b.call->args[0] = 42;
        const auto stores = labCompareCalls(*lab, a, b);
        CHECK(stores && stores->effectAt && !stores->branchAt && stores->a.result == 21 && stores->b.result == 42);
        CHECK(stores && !labDifferences(stores->a, stores->b).empty());
        b.call = a.call = LabCall{at("crashes"), {16}, LabAbi::SystemV};
        const auto failed = labCompareCalls(*lab, a, b);
        CHECK(failed && failed->paths.truncated && failed->a.end == LabEnd::Crashed && failed->b.end == LabEnd::Crashed);
    }

    std::printf("== fonction par l'exemple\n");
    std::vector<uint64_t> functions;
    for (const auto& mod : proc.modules())
        if (mod.path == argv[1] || mod.name.find("labtarget") != std::string::npos) {
            if (auto a = analyzeModule(proc, &symbols, mod))
                for (const auto& f : a->functions) functions.push_back(f.start);
            break;
        }
    CHECK(functions.size() > 15);
    auto example = [](const char* in, LabValue out) { return LabExample{{false, 0, text(in)}, std::move(out)}; };
    auto find = [&](const std::vector<LabExample>& ex) { return labFindFunctions(*lab, functions, ex, {}, LabAbi::SystemV); };
    auto f1 = find({example("hello", {true, 0x4F9F2CAB, {}})});
    CHECK(f1.size() == 1 && f1[0].function == fnv && f1[0].where == LabMatch::Where::Result && f1[0].args.size() == 2);
    auto f2 = find({example("hello", {false, 0, text("HELLO")})});
    CHECK(f2.size() == 1 && f2[0].function == upper && f2[0].where == LabMatch::Where::InPlace && f2[0].args.size() == 1);
    auto f3 = find({example("ABC", {false, 0, {0x03, 0x01, 0x03}})});
    CHECK(f3.size() == 1 && f3[0].function == encode && f3[0].where == LabMatch::Where::Output && f3[0].args.size() == 3);
    CHECK(find({example("x", {true, 0x12345678, {}})}).empty()); // always() : ne dépend pas de l'entrée
    CHECK(find({example("hello", {true, 0x4F9F2CAB, {}}), example("world", {true, 1, {}})}).empty());
    auto f4 = find({LabExample{{true, 200, {}}, {true, 6, {}}}, LabExample{{true, 1000, {}}, {true, 30, {}}}});
    CHECK(f4.size() == 1 && f4[0].function == at("modulo"));

    std::printf("== influence\n");
    LabRun run;
    run.call = LabCall{check, {lab->input()}, LabAbi::SystemV};
    run.writes.push_back({lab->input(), text("LabX!7")});
    auto map = labInfluence(*lab, run, lab->input(), 6);
    CHECK(map && map->bytes.size() == 6 && map->base.end == LabEnd::Returned && map->base.result == 0);
    if (map) {
        CHECK(map->bytes[3].readAt && map->bytes[3].effectAt); // comparé en premier
        CHECK(!map->bytes[0].changesResult && !map->bytes[2].branchAt); // jamais atteint
        const auto& t = map->bytes[3].touched;
        CHECK(std::find(t.begin(), t.end(), map->bytes[3].effectAt) != t.end());
    }
    run.writes[0].bytes = text("Labo!7");
    map = labInfluence(*lab, run, lab->input(), 6);
    CHECK(map && map->base.result == 1);
    if (map)
        for (const auto& b : map->bytes) {
            CHECK(std::is_sorted(b.touched.begin(), b.touched.end()));
            CHECK(std::binary_search(b.touched.begin(), b.touched.end(), b.branchAt) && std::binary_search(b.touched.begin(), b.touched.end(), b.effectAt));
        }
    if (map)
        for (const auto& b : map->bytes) CHECK(b.readAt >= check && b.readAt < check + 0x100 && b.branchAt && b.changesResult && b.outcome.result == 0);

    // Octet transformé puis rangé en mémoire : le calcul et l'écriture sont touchés.
    LabRun store;
    store.call = LabCall{encode, {lab->output(), lab->input(), 3}, LabAbi::SystemV};
    store.writes.push_back({lab->input(), text("ABC")});
    store.read = {{lab->output(), 3}};
    map = labInfluence(*lab, store, lab->input(), 3);
    CHECK(map && map->bytes[0].changesResult && !map->bytes[0].branchAt && map->bytes[0].touched.size() >= 2);

    std::printf("== formule\n");
    auto law = [&](const char* name, int n) {
        const uint64_t f = at(name);
        return labFormula(*lab, f, n, labConstants(*lab, f, 0), LabAbi::SystemV);
    };
    CHECK(law("mba_add", 2).formula.text == "x + y");
    const auto mix = law("mba_mix", 2).formula;
    std::printf("   mba_mix : %s (%d bits)\n", mix.text.c_str(), mix.bits);
    CHECK(!mix.text.empty() && mix.bits == 32);
    CHECK(law("is_less", 2).formula.text == "x < y");
    const auto mod = law("modulo", 1).formula;
    std::printf("   modulo : %s\n", mod.text.c_str());
    const auto hash = law("scramble", 1).formula;
    CHECK(hash.text.empty() && !hash.linear && hash.avalanche > 0.3);
    const auto linear = law("xorshift", 1).formula;
    CHECK(linear.linear || !linear.text.empty());
    CHECK(law("touches_file", 1).end == LabEnd::Blocked);

    std::printf("== escalade\n");
    std::vector<uint8_t> printable;
    for (int c = 33; c < 127; ++c) printable.push_back(static_cast<uint8_t>(c));
    const auto t0 = std::chrono::steady_clock::now();
    const size_t already = lab->runs();
    auto climb = labClimb(*lab, check, check, check + 0x200, 0, printable, LabAbi::SystemV);
    CHECK(climb && climb->input == text("Labo!7") && climb->resultChanged && climb->after.result == 1);
    std::printf("   %zu expériences, %.2f s\n", lab->runs() - already, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    // Rien ne filtre : pas d'invention.
    climb = labClimb(*lab, at("scramble"), at("scramble"), at("scramble") + 0x80, 4, printable, LabAbi::SystemV);
    CHECK(climb && !climb->decided[0] && !climb->decided[3]);

    std::printf("== programme intact\n");
    CHECK(childrenOf(pid) == 1); // le modèle
    std::printf("== comparaisons\n");
    auto compare = [&](const char* name, const char* input, LabCompareCalls calls = {}) {
        LabRun r;
        r.call = LabCall{at(name), {lab->input(), std::strlen(input)}, LabAbi::SystemV};
        const size_t count = lab->runs();
        LabCompareSetup setup;
        setup.run = r;
        setup.address = lab->input();
        setup.input = text(input);
        setup.lengthArgument = 1;
        setup.begin = at(name);
        setup.end = at(name) + 0x100;
        setup.calls = std::move(calls);
        const auto c = labCompare(*lab, setup);
        std::printf("   %s : %zu expériences, « %s », %zu comparaison(s)\n", name, lab->runs() - count, c ? std::string(c->input.begin(), c->input.end()).c_str() : "?",
                    c ? c->list.size() : 0);
        return c;
    };
    auto good = [&](const std::optional<LabComparisons>& c, const char* want) {
        return c && c->input == text(want) && c->resultChanged && static_cast<uint32_t>(c->after.result) == 1 && std::count(c->decided.begin(), c->decided.end(), false) == 0;
    };
    // Adresse du n-ième appel d'une fonction.
    auto called = [&](const char* name, int rank, LabCompareCall how) {
        LabCompareCalls calls;
        std::vector<uint8_t> code(0x40);
        CHECK(proc.read(at(name), code.data(), code.size()) == code.size());
        for (const auto& ins : disassemble(code.data(), code.size(), at(name), true, 30)) {
            if (ins.isCall && ins.target && --rank == 0) calls[*ins.target] = how;
            if (ins.isJump && ins.target && *ins.target < ins.address) break;
        }
        return calls;
    };
    // Après strlen : memcmp, que certains compilateurs appellent vraiment (GCC 13 en -O1).
    auto c = compare("licence", "abc", called("licence", 2, {LabCompareSide::Bytes, LabCompareSide::Bytes}));
    CHECK(good(c, "K7-blocs-Labo-42"));
    CHECK(c && !c->list.empty() && c->list[0].length && c->list[0].expected[0] == 16);
    CHECK(good(compare("vectored", "abc"), "seize-caracteres"));
    CHECK(good(compare("check", "abc"), "Labo!7"));
    c = compare("unlock", "je-tente"); // le bon mot mène à un appel système, retenu
    CHECK(c && c->input == text("sesame42") && c->after.end == LabEnd::Blocked);
    c = compare("mixed", "abcd"); // calculée octet par octet : résolue
    CHECK(c && c->list.size() == 1 && !c->list[0].offset && c->list[0].solved && c->list[0].from.size() == 4 && c->resultChanged && static_cast<uint32_t>(c->after.result) == 1);
    c = compare("hashed", "abcd"); // hachage : montré, mais pas résolu
    CHECK(c && c->list.size() == 1 && !c->list[0].solved && c->list[0].from.size() == 4 && c->list[0].expected == std::vector<uint8_t>({0x78, 0x56, 0x34, 0x12}) && c->input == text("abcd"));
    // Appel de strcmp, trouvé par son adresse.
    const LabCompareCalls calls = called("password", 1, {});
    CHECK(!calls.empty());
    CHECK(good(compare("password", "abc", calls), "tournesol"));
    CHECK(good(compare("password", "un-mot-trop-long", calls), "tournesol"));
    c = compare("scramble", "abcd");
    CHECK(c && !c->resultChanged && c->list.empty());
    lab.reset();
    CHECK(childrenOf(pid) == 0); // ramassé
    const auto after = dbg.registers(dbg.currentThread());
    CHECK(before && after && before->rip == after->rip && before->rsp == after->rsp && before->rax == after->rax);
    // Le programme meurt pendant une expérience : erreur propre.
    dbg.resume();
    stop = wait();
    CHECK(stop && stop->reason == StopReason::Exited);
    if (stop) std::printf("   %s\n", stop->message.c_str());
    CHECK(stop && stop->message.find("42") != std::string::npos);
    CHECK(!Lab::create(dbg, &err) && !err.empty());

    std::printf(failures ? "%d ÉCHEC(S)\n" : "OK\n", failures);
    return failures != 0;
}
