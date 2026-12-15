#include "luaengine.h"

#include "assistant.h"

#include "analysis.hpp"
#include "cheattable.h"
#include "debugger.hpp"
#include "disasm.hpp"
#include "expression.hpp"
#include "i18n.hpp"
#include "process.hpp"
#include "symbols.hpp"
#include "syscalls.hpp"
#include "types.hpp"
#include "workspace.h"

#include <QApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QStringList>
#include <QJsonObject>
#include <QTimer>

#include <algorithm>
#include <cctype>
#include <csignal>
#include <cstdio>
#include <set>
#include <cstring>

extern "C" {
#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>
}

using namespace cm;

namespace {

// Durée maximale d'un appel : au-delà, le script est interrompu (boucle infinie dans l'interface).
constexpr qint64 MaxRunMs = 10000;
const char* EngineKey = "dollydbg.engine";
const char* DeadlineKey = "dollydbg.deadline";

LuaEngine& engine(lua_State* L)
{
    lua_getfield(L, LUA_REGISTRYINDEX, EngineKey);
    auto* e = static_cast<LuaEngine*>(lua_touserdata(L, -1));
    lua_pop(L, 1);
    return *e;
}

Workspace& ws(lua_State* L) { return engine(L).workspace(); }

Process& openProcess(lua_State* L)
{
    if (!ws(L).isOpen()) luaL_error(L, T("aucun processus ouvert"));
    return ws(L).process();
}

// Adresse : un entier, ou une expression (« chenille-neon+13EE78 », « [pgame]+18C », symbole…).
uint64_t checkAddress(lua_State* L, int i)
{
    if (lua_isinteger(L, i)) return static_cast<uint64_t>(lua_tointeger(L, i));
    const char* expr = luaL_checkstring(L, i);
    std::string err;
    auto a = evaluateAddress(&openProcess(L), expr, &err);
    if (!a) luaL_error(L, T("adresse invalide « %s » : %s"), expr, err.c_str());
    return *a;
}

template <class T>
int readT(lua_State* L)
{
    T v{};
    const uint64_t a = checkAddress(L, 1);
    if (!openProcess(L).readExact(a, &v, sizeof v)) {
        lua_pushnil(L);
        return 1;
    }
    if constexpr (std::is_floating_point_v<T>) lua_pushnumber(L, static_cast<lua_Number>(v));
    else lua_pushinteger(L, static_cast<lua_Integer>(v));
    return 1;
}

template <class T>
int writeT(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    T v;
    if constexpr (std::is_floating_point_v<T>) v = static_cast<T>(luaL_checknumber(L, 2));
    else v = static_cast<T>(lua_isinteger(L, 2) ? lua_tointeger(L, 2) : static_cast<lua_Integer>(luaL_checknumber(L, 2)));
    lua_pushboolean(L, openProcess(L).write(a, &v, sizeof v));
    return 1;
}

bool gConsoleEcho = false; // mode sans interface (LuaEngine::setConsoleEcho)
bool consoleEcho() { return gConsoleEcho; }

// regions() → {{base, size, read, write, exec, image, shared, file}…} : zones de mémoire du processus.
int l_regions(lua_State* L)
{
    const auto regions = openProcess(L).regions();
    lua_createtable(L, int(regions.size()), 0);
    int i = 1;
    for (const MemoryRegion& r : regions) {
        lua_createtable(L, 0, 8);
        lua_pushinteger(L, lua_Integer(r.base));
        lua_setfield(L, -2, "base");
        lua_pushinteger(L, lua_Integer(r.size));
        lua_setfield(L, -2, "size");
        lua_pushboolean(L, r.readable);
        lua_setfield(L, -2, "read");
        lua_pushboolean(L, r.writable);
        lua_setfield(L, -2, "write");
        lua_pushboolean(L, r.executable);
        lua_setfield(L, -2, "exec");
        lua_pushboolean(L, r.image);
        lua_setfield(L, -2, "image");
        lua_pushboolean(L, r.shared);
        lua_setfield(L, -2, "shared");
        lua_pushstring(L, r.file.c_str());
        lua_setfield(L, -2, "file");
        lua_rawseti(L, -2, i++);
    }
    return 1;
}

// Le programme lancé s'arrête à son point d'entrée (voir dbg.onStop).
// launch(chemin[, {arg1, arg2…, stdin = "fichier"}]) → PID : lance le programme sous le débogueur.
int l_launch(lua_State* L)
{
    QString err;
    LaunchOptions options;
    if (lua_istable(L, 2)) {
        const lua_Integer n = luaL_len(L, 2);
        for (lua_Integer i = 1; i <= n; ++i) {
            lua_geti(L, 2, i);
            options.args.push_back(luaL_tolstring(L, -1, nullptr));
            lua_pop(L, 2); // valeur et sa conversion
        }
        lua_getfield(L, 2, "stdin");
        if (lua_isstring(L, -1)) options.stdinPath = lua_tostring(L, -1);
        lua_pop(L, 1);
    }
    if (!ws(L).launch(QString::fromUtf8(luaL_checkstring(L, 1)), &err, options)) return luaL_error(L, "%s", err.toUtf8().constData());
    lua_pushinteger(L, lua_Integer(ws(L).process().pid()));
    return 1;
}

// quit([code]) : ferme DollyDbg une fois le script rendu (fin d'un script lancé avec --headless).
int l_quit(lua_State* L)
{
    const int code = int(luaL_optinteger(L, 1, 0));
    Workspace* w = &ws(L);
    QTimer::singleShot(0, qApp, [code, w] {
        if (consoleEcho()) {
            // Sans interface : le débogueur est détaché, puis sortie directe (la destruction de la fenêtre hors
            // écran n'est pas sûre : conteneurs flottants détruits deux fois par la plateforme virtuelle).
            w->closeProcess();
            std::fflush(nullptr);
            std::exit(code);
        }
        QApplication::closeAllWindows(); // enregistre la disposition, détache le débogueur
        QCoreApplication::exit(code);
    });
    return 0;
}

int l_print(lua_State* L)
{
    QString line;
    const int n = lua_gettop(L);
    for (int i = 1; i <= n; ++i) {
        if (i > 1) line += QLatin1Char('\t');
        size_t len = 0;
        const char* s = luaL_tolstring(L, i, &len);
        line += QString::fromUtf8(s, qsizetype(len));
        lua_pop(L, 1);
    }
    engine(L).emitOutput(line);
    return 0;
}

int l_log(lua_State* L)
{
    ws(L).log(QString::fromUtf8(luaL_checkstring(L, 1)));
    return 0;
}

int l_readString(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    const auto max = static_cast<size_t>(luaL_optinteger(L, 2, 256));
    std::string buf(max, '\0');
    const size_t got = openProcess(L).read(a, buf.data(), max);
    buf.resize(got);
    if (auto z = buf.find('\0'); z != std::string::npos) buf.resize(z);
    lua_pushlstring(L, buf.data(), buf.size());
    return 1;
}

int l_writeString(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    size_t len = 0;
    const char* s = luaL_checklstring(L, 2, &len);
    const bool zero = lua_isnone(L, 3) || lua_toboolean(L, 3);
    std::vector<uint8_t> data(s, s + len);
    if (zero) data.push_back(0);
    lua_pushboolean(L, openProcess(L).write(a, data));
    return 1;
}

int l_readBytes(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    const auto n = static_cast<size_t>(luaL_checkinteger(L, 2));
    if (n > (64u << 20)) return luaL_error(L, T("lecture trop grande"));
    std::vector<uint8_t> buf(n);
    const size_t got = openProcess(L).read(a, buf.data(), n);
    lua_createtable(L, int(got), 0);
    for (size_t i = 0; i < got; ++i) {
        lua_pushinteger(L, buf[i]);
        lua_rawseti(L, -2, lua_Integer(i + 1));
    }
    return 1;
}

int l_writeBytes(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    std::vector<uint8_t> data;
    if (lua_istable(L, 2)) {
        const lua_Integer n = luaL_len(L, 2);
        for (lua_Integer i = 1; i <= n; ++i) {
            lua_rawgeti(L, 2, i);
            data.push_back(static_cast<uint8_t>(luaL_checkinteger(L, -1)));
            lua_pop(L, 1);
        }
    } else {
        for (int i = 2; i <= lua_gettop(L); ++i) data.push_back(static_cast<uint8_t>(luaL_checkinteger(L, i)));
    }
    lua_pushboolean(L, openProcess(L).write(a, data));
    return 1;
}

int l_address(lua_State* L)
{
    lua_pushinteger(L, static_cast<lua_Integer>(checkAddress(L, 1)));
    return 1;
}

int l_describe(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    std::string s = openProcess(L).describeAddress(a);
    // Fonction ou variable qui contient l'adresse : « Game::update+3808 (chenille-neon+13EE78) », nommée comme
    // dans le CPU (fflush@plt, sub_…).
    if (const std::string name = symbolicName(ws(L).symbols(), ws(L).analysis(a).get(), a); !name.empty())
        s = name + " (" + s + ")";
    lua_pushstring(L, s.c_str());
    return 1;
}

int l_hex(lua_State* L)
{
    lua_pushstring(L, hexAddress(static_cast<uint64_t>(luaL_checkinteger(L, 1))).c_str());
    return 1;
}

int l_disassemble(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    auto ins = disassembleOne(openProcess(L), a);
    if (!ins) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushstring(L, ins->text().c_str());
    lua_pushinteger(L, lua_Integer(ins->bytes.size()));
    return 2;
}

int l_process(lua_State* L)
{
    if (!ws(L).isOpen()) {
        lua_pushnil(L);
        return 1;
    }
    Process& p = ws(L).process();
    lua_createtable(L, 0, 3);
    lua_pushinteger(L, p.pid());
    lua_setfield(L, -2, "pid");
    lua_pushstring(L, p.name().c_str());
    lua_setfield(L, -2, "name");
    lua_pushboolean(L, p.is64Bit());
    lua_setfield(L, -2, "is64");
    return 1;
}

int l_modules(lua_State* L)
{
    auto mods = openProcess(L).modules();
    lua_createtable(L, int(mods.size()), 0);
    int i = 1;
    for (const ModuleInfo& m : mods) {
        lua_createtable(L, 0, 4);
        lua_pushstring(L, m.name.c_str());
        lua_setfield(L, -2, "name");
        lua_pushstring(L, m.path.c_str());
        lua_setfield(L, -2, "path");
        lua_pushinteger(L, lua_Integer(m.base));
        lua_setfield(L, -2, "base");
        lua_pushinteger(L, lua_Integer(m.size));
        lua_setfield(L, -2, "size");
        lua_rawseti(L, -2, i++);
    }
    return 1;
}

// Entrée de la table : numéro de ligne (1…) ou description exacte.
int checkEntry(lua_State* L, int i)
{
    auto* t = ws(L).table();
    if (lua_isinteger(L, i)) {
        const int row = int(lua_tointeger(L, i)) - 1;
        if (row < 0 || row >= t->rowCount()) luaL_error(L, T("pas de ligne %d dans la table"), row + 1);
        return row;
    }
    const QString d = QString::fromUtf8(luaL_checkstring(L, i));
    for (int r = 0; r < t->rowCount(); ++r)
        if (t->entry(r).description == d) return r;
    luaL_error(L, T("aucune entrée « %s » dans la table"), d.toUtf8().constData());
    return -1;
}

int l_tableEntries(lua_State* L)
{
    auto* t = ws(L).table();
    lua_createtable(L, t->rowCount(), 0);
    for (int r = 0; r < t->rowCount(); ++r) {
        const CheatEntry& e = t->entry(r);
        lua_createtable(L, 0, 5);
        lua_pushstring(L, e.description.toUtf8().constData());
        lua_setfield(L, -2, "description");
        lua_pushstring(L, e.kind == CheatEntry::Script ? "script" : e.kind == CheatEntry::Group ? "group" : "value");
        lua_setfield(L, -2, "kind");
        lua_pushstring(L, e.address.toUtf8().constData());
        lua_setfield(L, -2, "address");
        lua_pushboolean(L, e.active);
        lua_setfield(L, -2, "active");
        lua_pushstring(L, e.display.toUtf8().constData());
        lua_setfield(L, -2, "value");
        lua_rawseti(L, -2, r + 1);
    }
    return 1;
}

int l_setActive(lua_State* L)
{
    const int row = checkEntry(L, 1);
    QString err;
    const bool ok = ws(L).table()->setActive(row, lua_isnone(L, 2) || lua_toboolean(L, 2), &err);
    if (!ok) return luaL_error(L, "%s", err.toUtf8().constData());
    lua_pushboolean(L, 1);
    return 1;
}

int l_getValue(lua_State* L)
{
    const int row = checkEntry(L, 1);
    ws(L).table()->refresh();
    lua_pushstring(L, ws(L).table()->entry(row).display.toUtf8().constData());
    return 1;
}

int l_setValue(lua_State* L)
{
    const int row = checkEntry(L, 1);
    size_t len = 0;
    const char* v = luaL_tolstring(L, 2, &len);
    QString err;
    if (!ws(L).table()->setValue(row, QString::fromUtf8(v, qsizetype(len)), &err)) return luaL_error(L, "%s", err.toUtf8().constData());
    lua_pushboolean(L, 1);
    return 1;
}

int l_addValue(lua_State* L)
{
    CheatEntry e;
    e.kind = CheatEntry::Value;
    e.description = QString::fromUtf8(luaL_checkstring(L, 1));
    e.address = QString::fromUtf8(luaL_checkstring(L, 2));
    const std::string type = luaL_optstring(L, 3, "int32");
    static const std::map<std::string, ValueType> types{{"byte", ValueType::Byte},     {"int16", ValueType::Int16},
                                                        {"int32", ValueType::Int32},   {"int64", ValueType::Int64},
                                                        {"float", ValueType::Float},   {"double", ValueType::Double}};
    auto it = types.find(type);
    if (it == types.end()) return luaL_error(L, T("type inconnu « %s » (byte, int16, int32, int64, float, double)"), type.c_str());
    e.type = it->second;
    ws(L).table()->addEntry(e);
    return 0;
}

// --- Débogueur ---

DebugSession& attachedDebugger(lua_State* L)
{
    QString err;
    if (!ws(L).attach(&err)) luaL_error(L, T("débogueur : %s"), err.toUtf8().constData());
    return *ws(L).debugger();
}

int l_dbgPause(lua_State* L) { attachedDebugger(L).pause(); return 0; }
int l_dbgContinue(lua_State* L) { attachedDebugger(L).resume(); return 0; }
int l_dbgStep(lua_State* L) { attachedDebugger(L).stepInto(); return 0; }
int l_dbgStepOver(lua_State* L) { attachedDebugger(L).stepOver(); return 0; }
int l_dbgStepOut(lua_State* L) { attachedDebugger(L).stepOut(); return 0; }
int l_dbgRunToRet(lua_State* L) { attachedDebugger(L).runUntilReturn(); return 0; }
int l_dbgRunToBranch(lua_State* L) { attachedDebugger(L).runUntilBranch(); return 0; }
// dbg.runToUser() → vrai, ou faux et la raison : continue jusqu'au retour dans le module principal.
int l_dbgRunToUser(lua_State* L)
{
    attachedDebugger(L);
    QString err;
    const bool ok = ws(L).runToUserCode(&err);
    lua_pushboolean(L, ok);
    if (ok) return 1;
    lua_pushstring(L, err.toUtf8().constData());
    return 2;
}
// dbg.runUntil(condition[, max[, parDessusLesCall]]) → vrai, ou faux et l'erreur de la condition.
int l_dbgRunUntil(lua_State* L)
{
    std::string err;
    const bool ok = attachedDebugger(L).runUntilCondition(luaL_checkstring(L, 1), static_cast<int>(luaL_optinteger(L, 2, 1'000'000)),
                                                          lua_isnoneornil(L, 3) ? true : lua_toboolean(L, 3), &err);
    lua_pushboolean(L, ok);
    if (ok) return 1;
    lua_pushstring(L, err.c_str());
    return 2;
}
// dbg.stealth([actif]) → état : mode furtif (cache le débogueur au programme).
int l_dbgStealth(lua_State* L)
{
    if (!lua_isnoneornil(L, 1)) ws(L).setStealth(lua_toboolean(L, 1));
    lua_pushboolean(L, ws(L).stealth());
    return 1;
}
// dbg.hideTime([actif]) → état : temps caché au prochain lancement (horloges et rdtsc sans le temps d'arrêt).
int l_dbgHideTime(lua_State* L)
{
    if (!lua_isnoneornil(L, 1)) ws(L).setHideTime(lua_toboolean(L, 1));
    lua_pushboolean(L, ws(L).hideTime());
    return 1;
}
// dbg.catchSyscall(nom | numéro | "*"[, arrêter = true]) : surveille un appel système (ou tous) ; arrêt à
// l'entrée et à la sortie de l'appel, ou simple ligne au journal si 'arrêter' est faux.
int l_dbgCatchSyscall(lua_State* L)
{
    long nr = -1;
    if (lua_type(L, 1) == LUA_TNUMBER) {
        nr = long(luaL_checkinteger(L, 1));
    } else {
        const std::string name = luaL_checkstring(L, 1);
        if (name != "*" && (nr = syscallNumber(name)) < 0) return luaL_error(L, T("appel système inconnu : %s"), name.c_str());
    }
    const bool stop = lua_isnoneornil(L, 2) || lua_toboolean(L, 2);
    auto list = ws(L).syscallCatches();
    list.erase(std::remove_if(list.begin(), list.end(), [nr](const SyscallCatch& c) { return c.nr == nr; }), list.end());
    list.push_back({nr, stop});
    ws(L).setSyscallCatches(std::move(list));
    return 0;
}
// dbg.uncatchSyscall([nom | numéro | "*"]) : retire une surveillance ; sans argument, toutes.
int l_dbgUncatchSyscall(lua_State* L)
{
    auto list = ws(L).syscallCatches();
    if (lua_isnoneornil(L, 1)) {
        list.clear();
    } else {
        long nr = -1;
        if (lua_type(L, 1) == LUA_TNUMBER) nr = long(luaL_checkinteger(L, 1));
        else if (const std::string name = luaL_checkstring(L, 1); name != "*") {
            if ((nr = syscallNumber(name)) < 0) return luaL_error(L, T("appel système inconnu : %s"), name.c_str());
        }
        list.erase(std::remove_if(list.begin(), list.end(), [nr](const SyscallCatch& c) { return c.nr == nr; }), list.end());
    }
    ws(L).setSyscallCatches(std::move(list));
    return 0;
}
// dbg.syscallCatches() → {{name, nr, stop}…} ; name vaut "*" et nr -1 pour « tous les appels ».
int l_dbgSyscallCatches(lua_State* L)
{
    const auto& list = ws(L).syscallCatches();
    lua_createtable(L, int(list.size()), 0);
    int i = 1;
    for (const SyscallCatch& c : list) {
        lua_createtable(L, 0, 3);
        lua_pushstring(L, c.nr < 0 ? "*" : syscallName(c.nr).c_str());
        lua_setfield(L, -2, "name");
        lua_pushinteger(L, c.nr);
        lua_setfield(L, -2, "nr");
        lua_pushboolean(L, c.stop);
        lua_setfield(L, -2, "stop");
        lua_rawseti(L, -2, i++);
    }
    return 1;
}
// Table {name, code, stop, pass} d'un signal.
void pushSignal(lua_State* L, uint32_t code, const SignalPolicy& p)
{
    // Nom court (SIGSEGV) ; signalName() y ajoute la description.
    std::string name = DebugSession::signalName(code);
    for (const SignalInfo& s : DebugSession::knownSignals())
        if (s.code == code) name = s.name;
    lua_createtable(L, 0, 4);
    lua_pushstring(L, name.c_str());
    lua_setfield(L, -2, "name");
    lua_pushinteger(L, code);
    lua_setfield(L, -2, "code");
    lua_pushboolean(L, p.stop);
    lua_setfield(L, -2, "stop");
    lua_pushboolean(L, p.pass);
    lua_setfield(L, -2, "pass");
}
// dbg.signal(nom | code[, {stop = bool, pass = bool}]) → {name, code, stop, pass} : s'arrêter sur un signal
// (SIGSEGV, "segv", 11…) et le transmettre au programme ou non ; réglage enregistré comme celui du dialogue.
// dbg.signal() → liste de tous les signaux connus.
int l_dbgSignal(lua_State* L)
{
    Workspace& w = ws(L);
    if (lua_isnoneornil(L, 1)) {
        const auto& all = DebugSession::knownSignals();
        lua_createtable(L, int(all.size()), 0);
        int i = 1;
        for (const SignalInfo& s : all) {
            pushSignal(L, s.code, w.signalPolicy(s.code));
            lua_rawseti(L, -2, i++);
        }
        return 1;
    }
    uint32_t code = 0;
    bool found = false;
    if (lua_type(L, 1) == LUA_TNUMBER) {
        code = static_cast<uint32_t>(luaL_checkinteger(L, 1));
        found = true;
    } else {
        std::string want = luaL_checkstring(L, 1);
        for (char& c : want) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        for (const SignalInfo& s : DebugSession::knownSignals()) {
            const std::string name = s.name;
            if (name == want || name == "SIG" + want) {
                code = s.code;
                found = true;
                break;
            }
        }
        if (!found) return luaL_error(L, T("signal inconnu : %s"), lua_tostring(L, 1));
    }
    SignalPolicy p = w.signalPolicy(code);
    if (lua_istable(L, 2)) {
        lua_getfield(L, 2, "stop");
        if (!lua_isnil(L, -1)) p.stop = lua_toboolean(L, -1);
        lua_getfield(L, 2, "pass");
        if (!lua_isnil(L, -1)) p.pass = lua_toboolean(L, -1);
        lua_pop(L, 2);
        w.setSignalPolicy(code, p);
    }
    pushSignal(L, code, p);
    return 1;
}
// dbg.runToUnpacked() : reprend jusqu'au point d'entrée du programme décompressé en mémoire (UPX…).
int l_dbgRunToUnpacked(lua_State* L) { attachedDebugger(L).runToUnpacked(); return 0; }
int l_dbgDetach(lua_State* L)
{
    ws(L).detach();
    return 0;
}
int l_dbgStopped(lua_State* L)
{
    lua_pushboolean(L, ws(L).attached() && ws(L).stopped());
    return 1;
}
// dbg.breakpoint(a[, matériel[, condition]]) : condition, fonction(regs) appelée à chaque passage ; faux ou
// nil en retour, le programme repart sans arrêt visible (rien n'est rafraîchi ni journalisé).
constexpr const char* ConditionsKey = "dollydbg.bpConditions";
void setCondition(lua_State* L, int breakpoint, int fn) // fn : index de la fonction, 0 pour retirer
{
    lua_getfield(L, LUA_REGISTRYINDEX, ConditionsKey);
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        if (!fn) return;
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_setfield(L, LUA_REGISTRYINDEX, ConditionsKey);
    }
    if (fn) lua_pushvalue(L, fn);
    else lua_pushnil(L);
    lua_rawseti(L, -2, breakpoint);
    lua_pop(L, 1);
}
int l_dbgBreakpoint(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    DebugSession& d = attachedDebugger(L);
    if (!lua_isnoneornil(L, 3)) luaL_checktype(L, 3, LUA_TFUNCTION);
    int id = d.breakpointAt(a);
    if (!id && ws(L).addBreakpoint(a, WatchKind::Execute, 1, lua_toboolean(L, 2))) id = d.breakpointAt(a);
    if (id) setCondition(L, id, lua_isfunction(L, 3) ? 3 : 0);
    lua_pushboolean(L, id != 0);
    return 1;
}
// dbg.logpoint(a, texte) → vrai : point d'arrêt journal, le programme n'est pas arrêté. Le texte accepte
// {rax}, {[rbp-8]}, {[rsi]:1}, {ecx:d}, {[rdi]:s}, {hits}… (voir le dialogue Journal… des points d'arrêt).
int l_dbgLogpoint(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    const std::string message = luaL_checkstring(L, 2);
    DebugSession& d = attachedDebugger(L);
    if (!d.breakpointAt(a) && !ws(L).addBreakpoint(a, WatchKind::Execute, 1, false)) {
        lua_pushboolean(L, false);
        return 1;
    }
    const bool ok = d.setBreakpointLogMessage(d.breakpointAt(a), message);
    emit ws(L).breakpointsChanged();
    lua_pushboolean(L, ok);
    return 1;
}
// dbg.condition(a, texte) → vrai : condition du point d'arrêt en 'a' (« rax == 5 », « lua: regs.rdi % 4 == 2 »,
// vide : toujours), comme dans le dialogue Condition… ; faux et message si elle est invalide.
int l_dbgCondition(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    const char* text = luaL_checkstring(L, 2);
    DebugSession& d = attachedDebugger(L);
    const int id = d.breakpointAt(a);
    std::string err = T("aucun point d'arrêt à cette adresse");
    const bool ok = id && d.setBreakpointCondition(id, text, &err);
    lua_pushboolean(L, ok);
    if (ok) emit ws(L).breakpointsChanged();
    else lua_pushstring(L, err.c_str());
    return ok ? 1 : 2;
}
// dbg.watch(a[, taille[, "w" | "rw"]]) → vrai : point d'arrêt matériel sur les données (1, 2, 4 ou 8 octets),
// en écriture ("w", par défaut) ou en lecture et écriture ("rw").
int l_dbgWatch(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    const int size = int(luaL_optinteger(L, 2, 4));
    if (size != 1 && size != 2 && size != 4 && size != 8) return luaL_error(L, T("taille de surveillance : 1, 2, 4 ou 8 octets"));
    const std::string mode = luaL_optstring(L, 3, "w");
    if (mode != "w" && mode != "rw") return luaL_error(L, T("mode de surveillance : \"w\" ou \"rw\""));
    attachedDebugger(L);
    lua_pushboolean(L, ws(L).addBreakpoint(a, mode == "w" ? WatchKind::Write : WatchKind::Access, size, true));
    return 1;
}
// dbg.unwatch(a) → vrai si une surveillance de données à cette adresse a été retirée.
int l_dbgUnwatch(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    DebugSession& d = attachedDebugger(L);
    bool removed = false;
    for (const Breakpoint& b : d.breakpoints())
        if (b.address == a && b.kind != WatchKind::Execute) removed = d.removeBreakpoint(b.id) || removed;
    if (removed) emit ws(L).breakpointsChanged();
    lua_pushboolean(L, removed);
    return 1;
}
// dbg.kill() : tue le programme débogué.
int l_dbgKill(lua_State* L)
{
#ifndef _WIN32
    lua_pushboolean(L, ws(L).isOpen() && ::kill(static_cast<pid_t>(ws(L).process().pid()), SIGKILL) == 0);
#else
    lua_pushboolean(L, false);
#endif
    return 1;
}
int l_dbgRemoveBreakpoint(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    DebugSession& d = attachedDebugger(L);
    const int id = d.breakpointAt(a);
    const bool removed = id && d.removeBreakpoint(id);
    if (removed) setCondition(L, id, 0);
    lua_pushboolean(L, removed);
    if (id) emit ws(L).breakpointsChanged();
    return 1;
}

void pushRegisters(lua_State* L, const CpuRegisters& r)
{
    lua_createtable(L, 0, 18);
    const std::pair<const char*, uint64_t> regs[] = {
        {"rax", r.rax}, {"rbx", r.rbx}, {"rcx", r.rcx}, {"rdx", r.rdx}, {"rsi", r.rsi}, {"rdi", r.rdi},
        {"rbp", r.rbp}, {"rsp", r.rsp}, {"r8", r.r8},   {"r9", r.r9},   {"r10", r.r10}, {"r11", r.r11},
        {"r12", r.r12}, {"r13", r.r13}, {"r14", r.r14}, {"r15", r.r15}, {"rip", r.rip}, {"rflags", r.rflags}};
    for (auto& [n, v] : regs) {
        lua_pushinteger(L, static_cast<lua_Integer>(v));
        lua_setfield(L, -2, n);
    }
}

int l_dbgRegisters(lua_State* L)
{
    if (!ws(L).attached() || !ws(L).stopped()) return luaL_error(L, T("le programme doit être arrêté par le débogueur"));
    auto r = ws(L).debugger()->registers(ws(L).debugger()->currentThread());
    if (!r) {
        lua_pushnil(L);
        return 1;
    }
    pushRegisters(L, *r);
    return 1;
}

// dbg.trace(n[, sansEntrerDansLesAppels]) : exécute n instructions pas à pas en les enregistrant ; le programme
// s'arrête à la fin (dbg.stopped()), le résultat se lit avec dbg.traceLog().
int l_dbgTrace(lua_State* L)
{
    if (!ws(L).attached() || !ws(L).stopped()) return luaL_error(L, T("le programme doit être arrêté par le débogueur"));
    // Troisième argument vrai : la trace reste dans le module de l'instruction courante.
    std::optional<ModuleInfo> mod;
    if (lua_toboolean(L, 3))
        if (auto r = ws(L).debugger()->registers(ws(L).debugger()->currentThread())) mod = ws(L).process().moduleAt(r->rip);
    ws(L).debugger()->trace(static_cast<int>(luaL_checkinteger(L, 1)), lua_toboolean(L, 2), mod ? mod->base : 0, mod ? mod->end() : 0);
    return 0;
}

// dbg.traceLog([premier[, nombre]]) → {{address, thread, text, regs, mem = {address, size, write, before, after[, bytes, bytesAfter]}}…}
// (bytes, bytesAfter : tous les octets d'un accès SSE / AVX, chaînes binaires)
int l_dbgTraceLog(lua_State* L)
{
    if (!ws(L).attached()) return luaL_error(L, T("le programme doit être arrêté par le débogueur"));
    const std::vector<TraceEntry> log = ws(L).debugger()->traceLog();
    const lua_Integer first = std::max<lua_Integer>(luaL_optinteger(L, 1, 1), 1);
    const lua_Integer count = luaL_optinteger(L, 2, static_cast<lua_Integer>(log.size()));
    const bool is64 = ws(L).process().is64Bit();
    lua_newtable(L);
    int out = 1;
    for (lua_Integer i = first - 1; i < static_cast<lua_Integer>(log.size()) && out <= count; ++i) {
        const TraceEntry& e = log[static_cast<size_t>(i)];
        lua_createtable(L, 0, 5);
        lua_pushinteger(L, static_cast<lua_Integer>(e.address));
        lua_setfield(L, -2, "address");
        lua_pushinteger(L, e.threadId);
        lua_setfield(L, -2, "thread");
        auto ins = e.length ? disassemble(e.bytes.data(), e.length, e.address, is64, 1) : std::vector<Instruction>();
        lua_pushstring(L, ins.empty() ? "??" : ins.front().text().c_str());
        lua_setfield(L, -2, "text");
        pushRegisters(L, e.regs);
        lua_setfield(L, -2, "regs");
        // mem : accès de l'opérande (ou de la pile) ; mem2 : second accès (source de movs, pile de push [x]).
        // size : taille réelle de l'accès (16 pour SSE…) ; before / after : ses 8 premiers octets au plus.
        auto pushAccess = [&](uint64_t address, uint8_t size, bool write, uint64_t before, uint64_t after, const char* field) {
            lua_createtable(L, 0, 5);
            lua_pushinteger(L, static_cast<lua_Integer>(address));
            lua_setfield(L, -2, "address");
            lua_pushinteger(L, size);
            lua_setfield(L, -2, "size");
            lua_pushboolean(L, write);
            lua_setfield(L, -2, "write");
            lua_pushinteger(L, static_cast<lua_Integer>(before));
            lua_setfield(L, -2, "before");
            if (e.memDone && write) {
                lua_pushinteger(L, static_cast<lua_Integer>(after));
                lua_setfield(L, -2, "after");
            }
            lua_setfield(L, -2, field);
        };
        if (e.memSize) {
            pushAccess(e.memAddress, e.memSpan ? e.memSpan : e.memSize, e.memWrite, e.memBefore, e.memAfter, "mem");
            // SSE / AVX : tous les octets (chaînes Lua binaires), avant et après une écriture.
            if (e.wide && e.wide->size() >= e.memSpan * 2u) {
                lua_getfield(L, -1, "mem");
                lua_pushlstring(L, reinterpret_cast<const char*>(e.wide->data()), e.memSpan);
                lua_setfield(L, -2, "bytes");
                if (e.memWrite && e.memDone) {
                    lua_pushlstring(L, reinterpret_cast<const char*>(e.wide->data() + e.memSpan), e.memSpan);
                    lua_setfield(L, -2, "bytesAfter");
                }
                lua_pop(L, 1);
            }
        }
        if (e.mem2Size) pushAccess(e.mem2Address, e.mem2Span ? e.mem2Span : e.mem2Size, e.mem2Write, e.mem2Before, e.mem2After, "mem2");
        lua_rawseti(L, -2, out++);
    }
    return 1;
}

// dbg.traceSlice(index[, {backward = bool, address = a, size = n, addresses = bool, control = bool}]) → {index…}
// control : dépendances de contrôle ; vers l'avant, corps d'un if (ou tour de boucle) dont la condition dépend de
// la valeur ; vers l'arrière, sauts conditionnels qui ont décidé de l'exécution, et l'origine de leur condition.
// Suivi de données dans la dernière trace : instructions qui dépendent de ce qu'écrit l'entrée 'index' (ou des
// octets [address, address + size) à partir de cette entrée) ; backward : instructions dont dépend ce qu'elle lit.
// addresses = false : une valeur suivie utilisée comme adresse ne transmet pas la dépendance.
int l_dbgTraceSlice(lua_State* L)
{
    if (!ws(L).attached()) return luaL_error(L, T("le programme doit être arrêté par le débogueur"));
    const std::vector<TraceEntry> log = ws(L).debugger()->traceLog();
    const lua_Integer index = luaL_checkinteger(L, 1);
    if (index < 1 || index > static_cast<lua_Integer>(log.size())) return luaL_error(L, T("indice hors de la trace"));
    bool backward = false, through = true, control = false;
    uint64_t address = 0;
    size_t size = 0;
    if (lua_istable(L, 2)) {
        lua_getfield(L, 2, "control");
        control = lua_toboolean(L, -1);
        lua_pop(L, 1);
        lua_getfield(L, 2, "backward");
        backward = lua_toboolean(L, -1);
        lua_getfield(L, 2, "addresses");
        through = lua_isnil(L, -1) || lua_toboolean(L, -1);
        lua_getfield(L, 2, "address");
        address = static_cast<uint64_t>(lua_tointeger(L, -1));
        lua_getfield(L, 2, "size");
        size = static_cast<size_t>(lua_tointeger(L, -1));
        lua_pop(L, 4);
    }
    const auto slice = traceSlice(log, static_cast<size_t>(index - 1), ws(L).process().is64Bit(), backward, address, size, through, control, &ws(L).process());
    lua_createtable(L, static_cast<int>(slice.size()), 0);
    for (size_t i = 0; i < slice.size(); ++i) {
        lua_pushinteger(L, static_cast<lua_Integer>(slice[i] + 1));
        lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
    }
    return 1;
}

int l_dbgSetRegister(lua_State* L)
{
    if (!ws(L).attached() || !ws(L).stopped()) return luaL_error(L, T("le programme doit être arrêté par le débogueur"));
    DebugSession& d = *ws(L).debugger();
    const uint32_t tid = d.currentThread();
    auto r = d.registers(tid);
    std::string err;
    // Syntaxe des affectations : nombres hexadécimaux ou #décimal.
    const std::string assign = std::string(luaL_checkstring(L, 1)) + " = #" + std::to_string(luaL_checkinteger(L, 2));
    if (!r || !DebugSession::applyAssignments(&ws(L).process(), assign, *r, &err) || !d.setRegisters(tid, *r, &err))
        return luaL_error(L, "%s", err.c_str());
    emit ws(L).stopStateChanged(false);
    return 0;
}

// --- Analyse ---

// dumpModule(a, chemin) → taille : enregistre en ELF l'image mémoire du module qui contient 'a'.
int l_dumpModule(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    const char* path = luaL_checkstring(L, 2);
    auto mod = openProcess(L).moduleAt(a);
    if (!mod) return luaL_error(L, T("aucun module à cette adresse"));
    std::string err;
    const uint64_t n = dumpElfImage(openProcess(L), *mod, path, &err);
    if (!n) return luaL_error(L, "%s", err.c_str());
    lua_pushinteger(L, lua_Integer(n));
    return 1;
}

int l_functions(lua_State* L)
{
    const uint64_t a = lua_isnoneornil(L, 1) ? ws(L).defaultCodeAddress() : checkAddress(L, 1);
    auto an = ws(L).analysis(a);
    if (!an) return luaL_error(L, T("module non analysé (Analyse › Analyser le module du CPU)"));
    lua_createtable(L, int(an->functions.size()), 0);
    int i = 1;
    for (const AnalyzedFunction& f : an->functions) {
        lua_createtable(L, 0, 4);
        lua_pushinteger(L, lua_Integer(f.start));
        lua_setfield(L, -2, "address");
        lua_pushinteger(L, lua_Integer(f.size));
        lua_setfield(L, -2, "size");
        lua_pushstring(L, f.displayName().c_str());
        lua_setfield(L, -2, "name");
        lua_pushinteger(L, f.callers);
        lua_setfield(L, -2, "callers");
        lua_rawseti(L, -2, i++);
    }
    return 1;
}

// constants([a]) → {{address, name, data}…} : constantes d'algorithmes connus (FNV-1a, CRC32, AES…) trouvées
// dans le module ; data : table dans les données, sinon valeur immédiate d'une instruction.
int l_constants(lua_State* L)
{
    const uint64_t a = lua_isnoneornil(L, 1) ? ws(L).defaultCodeAddress() : checkAddress(L, 1);
    auto an = ws(L).analysis(a);
    if (!an) return luaL_error(L, T("module non analysé (Analyse › Analyser le module du CPU)"));
    lua_createtable(L, int(an->constants.size()), 0);
    int i = 1;
    for (const KnownConstant& c : an->constants) {
        lua_createtable(L, 0, 3);
        lua_pushinteger(L, lua_Integer(c.address));
        lua_setfield(L, -2, "address");
        lua_pushstring(L, T(c.name.c_str()));
        lua_setfield(L, -2, "name");
        lua_pushboolean(L, c.data);
        lua_setfield(L, -2, "data");
        lua_rawseti(L, -2, i++);
    }
    return 1;
}

// dataTables([a]) → {{address, elementSize, count, users = {…}}…} : tableaux indexés par le code du module.
int l_dataTables(lua_State* L)
{
    const uint64_t a = lua_isnoneornil(L, 1) ? ws(L).defaultCodeAddress() : checkAddress(L, 1);
    auto an = ws(L).analysis(a);
    if (!an) return luaL_error(L, T("module non analysé (Analyse › Analyser le module du CPU)"));
    lua_createtable(L, int(an->dataTables.size()), 0);
    int i = 1;
    for (const DataTable& t : an->dataTables) {
        lua_createtable(L, 0, 4);
        lua_pushinteger(L, lua_Integer(t.address));
        lua_setfield(L, -2, "address");
        lua_pushinteger(L, t.elementSize);
        lua_setfield(L, -2, "elementSize");
        lua_pushinteger(L, t.count);
        lua_setfield(L, -2, "count");
        lua_createtable(L, int(t.users.size()), 0);
        for (size_t k = 0; k < t.users.size(); ++k) {
            lua_pushinteger(L, lua_Integer(t.users[k]));
            lua_rawseti(L, -2, lua_Integer(k + 1));
        }
        lua_setfield(L, -2, "users");
        std::string name = "table";
        if (auto* sy = ws(L).symbols())
            if (auto v = sy->variableAt(t.address); v && v->offset == 0) name = v->shortName;
        lua_pushstring(L, dataTableTemplate(t, name).c_str());
        lua_setfield(L, -2, "template");
        lua_rawseti(L, -2, i++);
    }
    return 1;
}

// hexTemplate(a, texte) : éditeur hexa de la mémoire sur 'a', modèle 'texte' appliqué avec 'a' pour base (toujours
// à la mémoire du processus, même si un fichier ouvert dans l'éditeur hexa est le document actif).
int l_hexTemplate(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    const char* text = luaL_checkstring(L, 2);
    emit ws(L).templateRequested(a, QString::fromUtf8(text));
    return 0;
}

// ai.tool(nom[, {arguments}]) → texte : exécute un outil de l'assistant (ceux que le modèle peut appeler).
int l_aiTool(lua_State* L)
{
    const char* name = luaL_checkstring(L, 1);
    QJsonObject args;
    if (lua_istable(L, 2)) {
        lua_pushnil(L);
        while (lua_next(L, 2)) {
            if (lua_type(L, -2) == LUA_TSTRING) {
                const QString key = QString::fromUtf8(lua_tostring(L, -2));
                if (lua_isinteger(L, -1)) args.insert(key, qint64(lua_tointeger(L, -1)));
                else if (lua_type(L, -1) == LUA_TNUMBER) args.insert(key, lua_tonumber(L, -1));
                else if (lua_type(L, -1) == LUA_TSTRING) args.insert(key, QString::fromUtf8(lua_tostring(L, -1)));
                else if (lua_type(L, -1) == LUA_TBOOLEAN) args.insert(key, bool(lua_toboolean(L, -1)));
            }
            lua_pop(L, 1);
        }
    }
    lua_pushstring(L, engine(L).assistant().callTool(QString::fromUtf8(name), args).toUtf8().constData());
    return 1;
}

// ai.ask(question, function(réponse, erreur) … end) : pose une question au modèle local ; la fonction reçoit la
// réponse entière, ou nil et le message d'erreur.
int l_aiAsk(lua_State* L)
{
    const char* question = luaL_checkstring(L, 1);
    luaL_checktype(L, 2, LUA_TFUNCTION);
    Assistant& a = engine(L).assistant();
    if (a.busy()) return luaL_error(L, T("l'assistant répond déjà à une question"));
    lua_pushvalue(L, 2);
    lua_setfield(L, LUA_REGISTRYINDEX, "dollydbg.aiAsk");
    a.ask(QString::fromUtf8(question));
    return 0;
}

// ai.core(chemin) : choisit le core pour cette conversation ; nil revient au débogueur.
int l_aiCore(lua_State* L)
{
    const QString path = QString::fromUtf8(luaL_optstring(L, 1, ""));
    const QString error = engine(L).assistant().selectCore(path);
    if (!error.isEmpty()) return luaL_error(L, "%s", error.toUtf8().constData());
    return 0;
}

// ai.model([nom]) → nom du modèle utilisé ; avec un argument, le choisit.
int l_aiModel(lua_State* L)
{
    if (!lua_isnoneornil(L, 1)) Assistant::setModel(QString::fromUtf8(luaL_checkstring(L, 1)));
    lua_pushstring(L, Assistant::model().toUtf8().constData());
    return 1;
}

// ai.context([jetons]) → taille du contexte demandée au serveur ; avec un argument, la change.
int l_aiContext(lua_State* L)
{
    if (!lua_isnoneornil(L, 1)) Assistant::setContextTokens(int(luaL_checkinteger(L, 1)));
    lua_pushinteger(L, Assistant::contextTokens());
    return 1;
}

// ai.allowActions(oui) : le modèle peut agir sur le programme (record_trace) sans demander ; refusé sinon dans
// un script (personne pour confirmer).
int l_aiAllowActions(lua_State* L)
{
    engine(L).assistant().setActionsAllowed(lua_toboolean(L, 1));
    return 0;
}

// ai.clear() : oublie la conversation en cours.
int l_aiClear(lua_State* L)
{
    engine(L).assistant().clear();
    return 0;
}

int l_xrefs(lua_State* L)
{
    const uint64_t a = checkAddress(L, 1);
    auto an = ws(L).analysis(a);
    if (!an) return luaL_error(L, T("module non analysé"));
    auto refs = an->refsTo(a);
    lua_createtable(L, int(refs.size()), 0);
    int i = 1;
    for (const CodeRef& r : refs) {
        lua_createtable(L, 0, 2);
        lua_pushinteger(L, lua_Integer(r.from));
        lua_setfield(L, -2, "from");
        lua_pushstring(L, refKindName(r.kind));
        lua_setfield(L, -2, "kind");
        lua_rawseti(L, -2, i++);
    }
    return 1;
}

int l_fieldUses(lua_State* L)
{
    const int64_t disp = luaL_checkinteger(L, 1);
    const uint64_t a = lua_isnoneornil(L, 2) ? ws(L).defaultCodeAddress() : checkAddress(L, 2);
    auto an = ws(L).analysis(a);
    if (!an) return luaL_error(L, T("module non analysé"));
    auto uses = an->fieldUses(disp);
    lua_createtable(L, int(uses.size()), 0);
    int i = 1;
    for (const FieldUse& u : uses) {
        lua_createtable(L, 0, 3);
        lua_pushinteger(L, lua_Integer(u.at));
        lua_setfield(L, -2, "address");
        lua_pushboolean(L, u.write);
        lua_setfield(L, -2, "write");
        lua_pushinteger(L, u.size);
        lua_setfield(L, -2, "size");
        lua_rawseti(L, -2, i++);
    }
    return 1;
}

// --- Minuteurs ---

int l_every(lua_State* L)
{
    const int ms = int(luaL_checkinteger(L, 1));
    luaL_checktype(L, 2, LUA_TFUNCTION);
    if (ms < 10) return luaL_error(L, T("intervalle trop court (10 ms minimum)"));
    lua_pushvalue(L, 2);
    const int ref = luaL_ref(L, LUA_REGISTRYINDEX);
    lua_pushinteger(L, engine(L).addTimer(ms, ref));
    return 1;
}

int l_stopTimer(lua_State* L)
{
    lua_pushboolean(L, engine(L).stopTimer(int(luaL_checkinteger(L, 1))));
    return 1;
}

// --- Interface (ui.*) : panneaux, adresses montrées, captures ---
int l_uiShow(lua_State* L)
{
    emit ws(L).toolRequested(QString::fromUtf8(luaL_checkstring(L, 1)));
    return 0;
}
int l_uiPage(lua_State* L)
{
    const auto& hook = LuaEngine::uiHooks().setPage;
    lua_pushboolean(L, hook && hook(QString::fromUtf8(luaL_checkstring(L, 1))));
    return 1;
}
int l_uiCode(lua_State* L)
{
    emit ws(L).codeRequested(checkAddress(L, 1));
    return 0;
}
int l_uiData(lua_State* L)
{
    emit ws(L).dataRequested(checkAddress(L, 1));
    return 0;
}
int l_uiGraph(lua_State* L)
{
    emit ws(L).graphRequested(checkAddress(L, 1));
    return 0;
}
int l_uiResize(lua_State* L)
{
    if (const auto& hook = LuaEngine::uiHooks().resize) hook(int(luaL_checkinteger(L, 1)), int(luaL_checkinteger(L, 2)));
    return 0;
}
// ui.screenshot(chemin[, panneau]) → vrai, ou faux et la raison : fenêtre entière, ou contenu d'un panneau.
int l_uiScreenshot(lua_State* L)
{
    const auto& hook = LuaEngine::uiHooks().screenshot;
    QString err = QStringLiteral("no window");
    const bool ok = hook && hook(QString::fromUtf8(luaL_checkstring(L, 1)), QString::fromUtf8(luaL_optstring(L, 2, "")), &err);
    lua_pushboolean(L, ok);
    if (ok) return 1;
    lua_pushstring(L, err.toUtf8().constData());
    return 2;
}
int l_help(lua_State* L)
{
    static constexpr const char* lines[] = {
        "Mémoire     readByte/Short/Integer/Qword/Float/Double(a), readString(a[, max]), readBytes(a, n)",
        "            writeByte/Short/Integer/Qword/Float/Double(a, v), writeString(a, s), writeBytes(a, {…})",
        "Adresses    address(expr) → entier, describe(a), hex(n), disassemble(a) → texte, taille",
        "            a : entier ou expression « module+décalage », « [pgame]+18C », symbole",
        "Processus   process() → {pid, name, is64}, modules() → {{name, path, base, size}…}",
        "            regions() → {{base, size, read, write, exec, image, shared, file}…}, launch(chemin) → pid, dbg.kill()",
        "            launch(chemin, {arg1, arg2…, stdin = \"fichier\"}) : avec des arguments et une entrée standard",
        "            dumpModule(a, chemin) → taille : image mémoire du module en fichier ELF (Linux)",
        "Table       tableEntries(), setActive(e[, on]), getValue(e), setValue(e, v), addValue(desc, adr[, type])",
        "            e : numéro de ligne ou description exacte",
        "Débogueur   dbg.pause(), dbg.continue(), dbg.step(), dbg.stepOver(), dbg.stepOut(), dbg.detach()",
        "            dbg.runToRet(), dbg.runToBranch() : arrêt sur le prochain ret / saut, avant qu'il ne s'exécute",
        "            dbg.runToUser() → ok[, raison] ; dbg.runUntil(condition[, max[, parDessusLesCall]]) → ok[, erreur]",
        "            dbg.breakpoint(a[, matériel[, condition]]), dbg.removeBreakpoint(a), dbg.stopped(), dbg.registers()",
        "            condition : function(regs) … end, faux → le programme repart sans arrêt visible",
        "            dbg.condition(a, texte) : condition du dialogue (« rax == 5 », « lua: regs.rdi % 4 == 2 », vide : toujours)",
        "            dbg.logpoint(a, \"opcode {[rsi]:1} rax={rax}\") : journal sans arrêt",
        "            dbg.setRegister(nom, valeur), dbg.onBreak(function(regs) … return true pour continuer end)",
        "            dbg.watch(a[, taille[, \"w\" | \"rw\"]]), dbg.unwatch(a) : point d'arrêt matériel sur des données",
        "            dbg.onStop(function(ev) … end) ; ev : {reason, address, thread, message, signal, breakpoint, code}",
        "            dbg.trace(n[, sansEntrer[, dansLeModule]]) puis dbg.traceLog([premier[, nombre]]) → {{address, text, regs, mem}…}",
        "            dbg.traceSlice(i[, {backward, address, size, addresses, control}]) → indices des instructions qui dépendent de l'entrée i",
        "            dbg.stealth([actif]) → état : cache le débogueur (ptrace(TRACEME), TracerPid)",
        "            dbg.hideTime([actif]) → état : au prochain lancement, horloges et rdtsc sans le temps passé à l'arrêt",
        "            dbg.runToUnpacked() : jusqu'au point d'entrée du programme décompressé en mémoire (UPX…)",
        "            dbg.catchSyscall(nom | numéro | \"*\"[, arrêter]), dbg.uncatchSyscall([nom]), dbg.syscallCatches()",
        "            dbg.onSyscall(function(appel, regs) … return true pour continuer end) ; appel : {name, nr, exit, text, thread}",
        "            dbg.signal(nom | code[, {stop, pass}]) → {name, code, stop, pass} ; dbg.signal() → tous les signaux",
        "Analyse     functions([a]), xrefs(a), fieldUses(décalage[, a]), constants([a]) → {{address, name, data}…}",
        "            dataTables([a]) → {{address, elementSize, count, users, template}…} : tableaux indexés par le code",
        "            hexTemplate(a, texte) : mémoire du processus sur a dans l'éditeur hexa, modèle appliqué avec a pour base (« u32 K[8] @ 0; »)",
        "Assistant   ai.ask(question, function(réponse, erreur) … end) : question au modèle local (Ollama)",
        "            ai.tool(nom[, {arguments}]) → texte : outil de l'assistant (disassemble, list_functions, xrefs, debug_state…)",
        "            ai.model([nom]) → modèle utilisé, ai.context([jetons]) → taille du contexte, ai.clear() : nouvelle conversation",
        "            ai.allowActions(oui) : le modèle peut tracer le programme sans confirmation (refusé sinon dans un script)",
        "Interface   ui.show(panneau), ui.page(\"debug\" | \"memory\" | \"cheat\" | \"analysis\" | \"hex\"), ui.resize(l, h)",
        "            ui.code(a), ui.data(a), ui.graph(a) : montrer a dans le CPU, la vue hexa, le graphe",
        "            ui.screenshot(chemin[, panneau]) → ok[, raison] : capture de la fenêtre ou d'un panneau (PNG, JPEG)",
        "Minuteurs   id = every(ms, fonction), stopTimer(id)",
        "Divers      print(…), log(texte) → Journal, help(), quit([code]) : ferme DollyDbg (scripts --headless)",
        "Console     Tab : compléter un nom (« dbg. » puis Tab : ses fonctions)",
        "Démarrage   les scripts .lua du dossier autorun et ceux de « dollydbg --script fichier.lua »"};
    QString help;
    for (const char* line : lines) help += QString::fromUtf8(T(line)) + QLatin1Char('\n');
    engine(L).emitOutput(help.trimmed());
    return 0;
}

int l_dbgOnBreak(lua_State* L)
{
    if (lua_isnoneornil(L, 1)) {
        lua_pushnil(L);
    } else {
        luaL_checktype(L, 1, LUA_TFUNCTION);
        lua_pushvalue(L, 1);
    }
    lua_setfield(L, LUA_REGISTRYINDEX, "dollydbg.onBreak");
    return 0;
}

// dbg.onStop(fonction | nil) : appelée à chaque arrêt signalé (pas, pause, point d'arrêt, signal, trace,
// appel système) et à la fin du programme, avec {reason, address, thread, message, signal, breakpoint}.
int l_dbgOnStop(lua_State* L)
{
    if (lua_isnoneornil(L, 1)) {
        lua_pushnil(L);
    } else {
        luaL_checktype(L, 1, LUA_TFUNCTION);
        lua_pushvalue(L, 1);
    }
    lua_setfield(L, LUA_REGISTRYINDEX, "dollydbg.onStop");
    return 0;
}

// dbg.onSyscall(fonction | nil) : appelée à chaque arrêt sur un appel système surveillé.
int l_dbgOnSyscall(lua_State* L)
{
    if (lua_isnoneornil(L, 1)) {
        lua_pushnil(L);
    } else {
        luaL_checktype(L, 1, LUA_TFUNCTION);
        lua_pushvalue(L, 1);
    }
    lua_setfield(L, LUA_REGISTRYINDEX, "dollydbg.onSyscall");
    return 0;
}

void hook(lua_State* L, lua_Debug*)
{
    lua_getfield(L, LUA_REGISTRYINDEX, DeadlineKey);
    auto* t = static_cast<QElapsedTimer*>(lua_touserdata(L, -1));
    lua_pop(L, 1);
    if (t && t->isValid() && t->elapsed() > MaxRunMs) luaL_error(L, T("interrompu : plus de %d s d'exécution"), int(MaxRunMs / 1000));
}

QElapsedTimer& deadline()
{
    static QElapsedTimer t;
    return t;
}

// Appel protégé avec délai maximal ; message d'erreur dans la console.
bool protectedCall(lua_State* L, LuaEngine& e, int nargs, int nresults)
{
    deadline().start();
    const int st = lua_pcall(L, nargs, nresults, 0);
    deadline().invalidate();
    if (st == LUA_OK) return true;
    e.emitOutput(QString::fromUtf8(lua_tostring(L, -1)), true);
    lua_pop(L, 1);
    return false;
}

// Valeur lisible pour la console : tables développées (deux niveaux, 30 éléments), entiers aussi en hexa.
QString display(lua_State* L, int i, int depth = 0)
{
    i = lua_absindex(L, i);
    if (lua_istable(L, i) && depth < 2) {
        QStringList parts;
        const lua_Integer n = static_cast<lua_Integer>(lua_rawlen(L, i));
        int count = 0;
        // Partie tableau, puis les clés nommées.
        for (lua_Integer k = 1; k <= n && count < 30; ++k, ++count) {
            lua_rawgeti(L, i, k);
            parts << display(L, -1, depth + 1);
            lua_pop(L, 1);
        }
        lua_pushnil(L);
        while (lua_next(L, i)) {
            const bool arrayKey = lua_isinteger(L, -2) && lua_tointeger(L, -2) >= 1 && lua_tointeger(L, -2) <= n;
            if (!arrayKey) {
                if (count++ >= 30) {
                    lua_pop(L, 2);
                    parts << QStringLiteral("…");
                    break;
                }
                lua_pushvalue(L, -2);
                const QString key = lua_type(L, -1) == LUA_TSTRING ? QString::fromUtf8(lua_tostring(L, -1)) : QStringLiteral("[%1]").arg(display(L, -1, 2));
                lua_pop(L, 1);
                parts << key + QStringLiteral(" = ") + display(L, -1, depth + 1);
            }
            lua_pop(L, 1);
        }
        if (n > 30) parts << QStringLiteral("… (%1 éléments)").arg(n);
        const QString sep = depth == 0 && parts.size() > 4 ? QStringLiteral(",\n  ") : QStringLiteral(", ");
        return parts.isEmpty() ? QStringLiteral("{}") : (sep.contains('\n') ? QStringLiteral("{\n  ") + parts.join(sep) + QStringLiteral("\n}")
                                                                              : QStringLiteral("{") + parts.join(sep) + QStringLiteral("}"));
    }
    if (lua_type(L, i) == LUA_TSTRING && depth > 0) return QStringLiteral("\"%1\"").arg(QString::fromUtf8(lua_tostring(L, i)));
    size_t len = 0;
    const char* s = luaL_tolstring(L, i, &len);
    QString v = QString::fromUtf8(s, qsizetype(len));
    lua_pop(L, 1);
    if (lua_isinteger(L, i) && std::llabs(lua_tointeger(L, i)) > 9)
        v += QStringLiteral(" (0x%1)").arg(QString::number(static_cast<qulonglong>(lua_tointeger(L, i)), 16).toUpper());
    return v;
}

} // namespace

LuaEngine::LuaEngine(Workspace& ws, QObject* parent) : QObject(parent), ws_(ws)
{
    open();
    // Une fonction Lua peut retenir des objets du script. La libérer quand son point disparaît,
    // y compris si l'utilisateur l'a retiré depuis la vue des points d'arrêt.
    auto pruneConditions = [this] {
        if (!L_) return;
        lua_getfield(L_, LUA_REGISTRYINDEX, ConditionsKey);
        if (lua_istable(L_, -1)) {
            std::set<int> live;
            if (ws_.attached())
                for (const auto& bp : ws_.debugger()->breakpoints()) live.insert(bp.id);
            lua_pushnil(L_);
            while (lua_next(L_, -2)) {
                lua_pop(L_, 1);
                const auto id = lua_tointeger(L_, -1);
                if (!live.count(int(id))) {
                    lua_pushnil(L_);
                    lua_rawseti(L_, -3, id);
                }
            }
        }
        lua_pop(L_, 1);
    };
    connect(&ws_, &Workspace::breakpointsChanged, this, pruneConditions);
    connect(&ws_, &Workspace::processChanged, this, pruneConditions);
    // Arrêt sur point d'arrêt : appelle dbg.onBreak(regs) ; vrai en retour = reprendre aussitôt.
    // Arrêt sur appel système : dbg.onSyscall(appel, regs), même convention.
    ws_.setBreakHandler(this, [this](const StopEvent& ev) {
        if (!L_) return false;
        const auto session = ws_.debugger()->sessionId();
        auto sameSession = [&] { return ws_.attached() && ws_.debugger()->sessionId() == session; };
        const bool sys = ev.reason == StopReason::Syscall;
        // Condition « lua: expression » saisie dans le dialogue Condition… : regs = registres de l'arrêt ; fausse,
        // on repart. Une instruction return peut aussi être écrite (« lua: local x = regs.rdi return x > 3 »).
        if (!sys && ev.breakpoint && ws_.debugger()) {
            std::string cond;
            for (const Breakpoint& b : ws_.debugger()->breakpoints())
                if (b.id == ev.breakpoint) cond = b.condition;
            if (cond.rfind("lua:", 0) == 0) {
                std::string code = cond.substr(4);
                const bool statements = code.find("return") != std::string::npos;
                code = "local regs = ...\n" + (statements ? code : "return (" + code + ")");
                bool stop = true; // erreur : arrêt, l'erreur est dans la console
                if (luaL_loadbuffer(L_, code.data(), code.size(), "condition") != LUA_OK) {
                    emitOutput(QString::fromUtf8(lua_tostring(L_, -1)), true);
                    lua_pop(L_, 1);
                } else {
                    auto r = ws_.debugger()->registers(ev.threadId);
                    if (r) pushRegisters(L_, *r);
                    else lua_pushnil(L_);
                    if (protectedCall(L_, *this, 1, 1)) {
                        stop = lua_toboolean(L_, -1);
                        lua_pop(L_, 1);
                    }
                }
                if (!sameSession()) return false;
                if (!stop) return true;
            }
        }
        // Condition Lua du point d'arrêt (dbg.breakpoint(a, matériel, fonction)) : fausse, on repart.
        if (!sys) {
            lua_getfield(L_, LUA_REGISTRYINDEX, ConditionsKey);
            if (lua_istable(L_, -1)) {
                lua_rawgeti(L_, -1, ev.breakpoint);
                lua_remove(L_, -2);
                if (lua_isfunction(L_, -1)) {
                    auto r = ws_.debugger() ? ws_.debugger()->registers(ev.threadId) : std::nullopt;
                    if (r) pushRegisters(L_, *r);
                    else lua_pushnil(L_);
                    bool stop = true; // erreur dans la condition : arrêt, l'erreur est dans la console
                    if (protectedCall(L_, *this, 1, 1)) {
                        stop = lua_toboolean(L_, -1);
                        lua_pop(L_, 1);
                    }
                    if (!sameSession()) return false;
                    if (!stop) return true;
                } else {
                    lua_pop(L_, 1);
                }
            } else {
                lua_pop(L_, 1);
            }
        }
        lua_getfield(L_, LUA_REGISTRYINDEX, sys ? "dollydbg.onSyscall" : "dollydbg.onBreak");
        if (!lua_isfunction(L_, -1)) {
            lua_pop(L_, 1);
            return false;
        }
        if (sys) {
            lua_createtable(L_, 0, 5);
            lua_pushstring(L_, syscallName(long(ev.syscall)).c_str());
            lua_setfield(L_, -2, "name");
            lua_pushinteger(L_, ev.syscall);
            lua_setfield(L_, -2, "nr");
            lua_pushboolean(L_, ev.syscallExit);
            lua_setfield(L_, -2, "exit");
            lua_pushstring(L_, ev.message.c_str());
            lua_setfield(L_, -2, "text");
            lua_pushinteger(L_, ev.threadId);
            lua_setfield(L_, -2, "thread");
        }
        auto r = ws_.debugger() ? ws_.debugger()->registers(ev.threadId) : std::nullopt;
        if (r) pushRegisters(L_, *r);
        else lua_pushnil(L_);
        bool cont = false;
        if (protectedCall(L_, *this, sys ? 2 : 1, 1)) {
            cont = lua_toboolean(L_, -1);
            lua_pop(L_, 1);
        }
        return cont;
    });
    // Tout arrêt signalé : dbg.onStop(événement).
    connect(&ws_, &Workspace::debugEvent, this, [this](const StopEvent& ev) {
        if (!L_) return;
        lua_getfield(L_, LUA_REGISTRYINDEX, "dollydbg.onStop");
        if (!lua_isfunction(L_, -1)) {
            lua_pop(L_, 1);
            return;
        }
        lua_createtable(L_, 0, 8);
        if (ev.reachedRunTarget) {
            lua_pushboolean(L_, true);
            lua_setfield(L_, -2, "reachedRunTarget");
        }
        if (ev.hasFaultAddress) {
            lua_pushinteger(L_, lua_Integer(ev.faultAddress));
            lua_setfield(L_, -2, "faultAddress");
        }
        lua_pushstring(L_, ev.reasonName());
        lua_setfield(L_, -2, "reason");
        lua_pushinteger(L_, lua_Integer(ev.address));
        lua_setfield(L_, -2, "address");
        lua_pushinteger(L_, ev.threadId);
        lua_setfield(L_, -2, "thread");
        lua_pushstring(L_, ev.message.c_str());
        lua_setfield(L_, -2, "message");
        lua_pushinteger(L_, ev.signal);
        lua_setfield(L_, -2, "signal");
        lua_pushinteger(L_, ev.breakpoint);
        lua_setfield(L_, -2, "breakpoint");
        if (ev.exitCode) {
            lua_pushinteger(L_, *ev.exitCode);
            lua_setfield(L_, -2, "code");
        }
        protectedCall(L_, *this, 1, 0);
    });
}

void LuaEngine::setConsoleEcho(bool on) { gConsoleEcho = on; }

void LuaEngine::emitOutput(const QString& text, bool error)
{
    if (gConsoleEcho) {
        std::FILE* f = error ? stderr : stdout;
        std::fputs(text.toUtf8().constData(), f);
        std::fputc('\n', f);
        std::fflush(f);
    }
    if (output) output(text, error);
}

LuaEngine::~LuaEngine()
{
    ws_.setBreakHandler(this, {});
    close();
}

void LuaEngine::open()
{
    L_ = luaL_newstate();
    luaL_openlibs(L_);
    lua_pushlightuserdata(L_, this);
    lua_setfield(L_, LUA_REGISTRYINDEX, EngineKey);
    lua_pushlightuserdata(L_, &deadline());
    lua_setfield(L_, LUA_REGISTRYINDEX, DeadlineKey);
    lua_sethook(L_, hook, LUA_MASKCOUNT, 10000);
    static const luaL_Reg globals[] = {
        {"print", l_print},
        {"log", l_log},
        {"help", l_help},
        {"readByte", readT<uint8_t>},
        {"readShort", readT<int16_t>},
        {"readInteger", readT<int32_t>},
        {"readQword", readT<int64_t>},
        {"readFloat", readT<float>},
        {"readDouble", readT<double>},
        {"readPointer", readT<uint64_t>},
        {"writeByte", writeT<uint8_t>},
        {"writeShort", writeT<int16_t>},
        {"writeInteger", writeT<int32_t>},
        {"writeQword", writeT<int64_t>},
        {"writeFloat", writeT<float>},
        {"writeDouble", writeT<double>},
        {"readString", l_readString},
        {"writeString", l_writeString},
        {"readBytes", l_readBytes},
        {"writeBytes", l_writeBytes},
        {"address", l_address},
        {"hexTemplate", l_hexTemplate},
        {"describe", l_describe},
        {"hex", l_hex},
        {"disassemble", l_disassemble},
        {"process", l_process},
        {"modules", l_modules},
        {"regions", l_regions},
        {"constants", l_constants},
        {"dataTables", l_dataTables},
        {"launch", l_launch},
        {"quit", l_quit},
        {"dumpModule", l_dumpModule},
        {"tableEntries", l_tableEntries},
        {"setActive", l_setActive},
        {"getValue", l_getValue},
        {"setValue", l_setValue},
        {"addValue", l_addValue},
        {"functions", l_functions},
        {"xrefs", l_xrefs},
        {"fieldUses", l_fieldUses},
        {"every", l_every},
        {"stopTimer", l_stopTimer},
        {nullptr, nullptr},
    };
    lua_pushglobaltable(L_);
    luaL_setfuncs(L_, globals, 0);
    lua_pop(L_, 1);
    static const luaL_Reg dbg[] = {
        {"pause", l_dbgPause},
        {"continue", l_dbgContinue},
        {"step", l_dbgStep},
        {"stepOver", l_dbgStepOver},
        {"stepOut", l_dbgStepOut},
        {"runToRet", l_dbgRunToRet},
        {"runToBranch", l_dbgRunToBranch},
        {"runToUser", l_dbgRunToUser},
        {"runUntil", l_dbgRunUntil},
        {"detach", l_dbgDetach},
        {"stealth", l_dbgStealth},
        {"hideTime", l_dbgHideTime},
        {"runToUnpacked", l_dbgRunToUnpacked},
        {"stopped", l_dbgStopped},
        {"breakpoint", l_dbgBreakpoint},
        {"condition", l_dbgCondition},
        {"logpoint", l_dbgLogpoint},
        {"removeBreakpoint", l_dbgRemoveBreakpoint},
        {"registers", l_dbgRegisters},
        {"trace", l_dbgTrace},
        {"traceLog", l_dbgTraceLog},
        {"traceSlice", l_dbgTraceSlice},
        {"setRegister", l_dbgSetRegister},
        {"onBreak", l_dbgOnBreak},
        {"onStop", l_dbgOnStop},
        {"watch", l_dbgWatch},
        {"unwatch", l_dbgUnwatch},
        {"kill", l_dbgKill},
        {"catchSyscall", l_dbgCatchSyscall},
        {"signal", l_dbgSignal},
        {"uncatchSyscall", l_dbgUncatchSyscall},
        {"syscallCatches", l_dbgSyscallCatches},
        {"onSyscall", l_dbgOnSyscall},
        {nullptr, nullptr},
    };
    luaL_newlib(L_, dbg);
    lua_setglobal(L_, "dbg");
    static const luaL_Reg ai[] = {
        {"tool", l_aiTool}, {"core", l_aiCore}, {"ask", l_aiAsk}, {"model", l_aiModel}, {"context", l_aiContext}, {"clear", l_aiClear}, {"allowActions", l_aiAllowActions}, {nullptr, nullptr},
    };
    luaL_newlib(L_, ai);
    lua_setglobal(L_, "ai");
    static const luaL_Reg ui[] = {
        {"show", l_uiShow}, {"page", l_uiPage}, {"code", l_uiCode}, {"data", l_uiData}, {"graph", l_uiGraph},
        {"resize", l_uiResize}, {"screenshot", l_uiScreenshot}, {nullptr, nullptr},
    };
    luaL_newlib(L_, ui);
    lua_setglobal(L_, "ui");
}

LuaEngine::UiHooks& LuaEngine::uiHooks()
{
    static UiHooks hooks;
    return hooks;
}

Assistant& LuaEngine::assistant()
{
    if (assistant_) return *assistant_;
    assistant_ = new Assistant(ws_, this);
    // Réponse (ou erreur) rendue à la fonction donnée à ai.ask.
    auto answer = [this](const QString& error) {
        if (!L_) return;
        lua_getfield(L_, LUA_REGISTRYINDEX, "dollydbg.aiAsk");
        if (!lua_isfunction(L_, -1)) {
            lua_pop(L_, 1);
            return;
        }
        lua_pushnil(L_);
        lua_setfield(L_, LUA_REGISTRYINDEX, "dollydbg.aiAsk");
        if (error.isEmpty()) {
            lua_pushstring(L_, aiAnswer_.toUtf8().constData());
            lua_pushnil(L_);
        } else {
            lua_pushnil(L_);
            lua_pushstring(L_, error.toUtf8().constData());
        }
        aiAnswer_.clear();
        protectedCall(L_, *this, 2, 0);
    };
    connect(&ws_, &Workspace::processChanged, this, [this] { aiAnswer_.clear(); });
    connect(assistant_, &Assistant::textAdded, this, [this](const QString& chunk) { aiAnswer_ += chunk; });
    connect(assistant_, &Assistant::toolCalled, this, [this](const QString&, const QString&, const QString&) { aiAnswer_.clear(); });
    connect(assistant_, &Assistant::revising, this, [this] { aiAnswer_.clear(); });
    connect(assistant_, &Assistant::finished, this, [answer] { answer(QString()); });
    connect(assistant_, &Assistant::failed, this, [answer](const QString& error) { answer(error.isEmpty() ? QStringLiteral("?") : error); });
    return *assistant_;
}

void LuaEngine::close()
{
    for (auto& [id, t] : timers_) delete t.first;
    timers_.clear();
    if (L_) lua_close(L_);
    L_ = nullptr;
}

std::vector<LuaEngine::Completion> LuaEngine::completions(const QString& expression) const
{
    std::vector<Completion> out;
    if (!L_) return out;
    QStringList parts = expression.split(QRegularExpression(QStringLiteral("[.:]")));
    const QString last = parts.takeLast();
    const int top = lua_gettop(L_);
    lua_pushglobaltable(L_);
    // Table ou valeur désignée par les éléments déjà écrits (accès bruts : aucun métaméthode n'est appelé).
    for (const QString& p : std::as_const(parts)) {
        if (!lua_istable(L_, -1)) {
            lua_settop(L_, top);
            return out;
        }
        const QByteArray key = p.toUtf8();
        lua_pushlstring(L_, key.constData(), size_t(key.size()));
        lua_rawget(L_, -2);
        lua_remove(L_, -2);
    }
    std::set<QString> seen;
    auto collect = [&](int index) {
        lua_pushnil(L_);
        while (lua_next(L_, index) != 0) {
            if (lua_type(L_, -2) == LUA_TSTRING) {
                const QString k = QString::fromUtf8(lua_tostring(L_, -2));
                static const QRegularExpression ident(QStringLiteral("^[A-Za-z_][A-Za-z0-9_]*$"));
                if (k.startsWith(last) && ident.match(k).hasMatch() && seen.insert(k).second)
                    out.push_back({k, lua_type(L_, -1) == LUA_TFUNCTION});
            }
            lua_pop(L_, 1);
        }
    };
    if (lua_istable(L_, -1)) collect(lua_gettop(L_));
    // Champs hérités par __index (méthodes des chaînes « s:upper », objets à métatable).
    if (lua_getmetatable(L_, -1)) {
        lua_pushliteral(L_, "__index");
        lua_rawget(L_, -2);
        if (lua_istable(L_, -1)) collect(lua_gettop(L_));
        lua_pop(L_, 2);
    }
    lua_settop(L_, top);
    if (parts.isEmpty()) {
        static const char* keywords[] = {"and",   "break", "do",  "else", "elseif", "end",    "false", "for",  "function", "goto", "if",
                                         "in",    "local", "nil", "not",  "or",     "repeat", "return", "then", "true",     "until", "while"};
        for (const char* k : keywords)
            if (QString::fromLatin1(k).startsWith(last) && seen.insert(QString::fromLatin1(k)).second) out.push_back({QString::fromLatin1(k), false});
    }
    std::sort(out.begin(), out.end(), [](const Completion& a, const Completion& b) { return a.name < b.name; });
    return out;
}

QString LuaEngine::autorunDirectory()
{
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + QStringLiteral("/autorun");
    QDir().mkpath(dir);
    return dir;
}

void LuaEngine::reset()
{
    close();
    open();
}

bool LuaEngine::run(const QString& code, const QString& chunkName)
{
    const QByteArray src = code.toUtf8();
    const QByteArray name = "=" + chunkName.toUtf8();
    const int top = lua_gettop(L_);
    // Une expression seule : afficher sa valeur.
    const QByteArray asExpr = "return " + src;
    if (luaL_loadbuffer(L_, asExpr.constData(), size_t(asExpr.size()), name.constData()) != LUA_OK) {
        lua_pop(L_, 1);
        if (luaL_loadbuffer(L_, src.constData(), size_t(src.size()), name.constData()) != LUA_OK) {
            emitOutput(QString::fromUtf8(lua_tostring(L_, -1)), true);
            lua_settop(L_, top);
            return false;
        }
    }
    if (!protectedCall(L_, *this, 0, LUA_MULTRET)) {
        lua_settop(L_, top);
        return false;
    }
    const int n = lua_gettop(L_) - top;
    if (n > 0) {
        QStringList values;
        for (int i = top + 1; i <= top + n; ++i) values << display(L_, i);
        emitOutput(values.join(QStringLiteral("   ")));
    }
    lua_settop(L_, top);
    return true;
}

int LuaEngine::addTimer(int ms, int callbackRef)
{
    const int id = nextTimer_++;
    auto* t = new QTimer(this);
    t->setInterval(ms);
    connect(t, &QTimer::timeout, this, [this, id] {
        auto it = timers_.find(id);
        if (it == timers_.end() || !L_) return;
        lua_rawgeti(L_, LUA_REGISTRYINDEX, it->second.second);
        lua_pushinteger(L_, id);
        // Une erreur arrête le minuteur (sinon le message se répéterait sans fin).
        if (!protectedCall(L_, *this, 1, 0)) {
            emitOutput(tr("Minuteur %1 arrêté.").arg(id), true);
            stopTimer(id);
        }
    });
    timers_[id] = {t, callbackRef};
    t->start();
    return id;
}

bool LuaEngine::stopTimer(int id)
{
    auto it = timers_.find(id);
    if (it == timers_.end()) return false;
    it->second.first->deleteLater();
    if (L_) luaL_unref(L_, LUA_REGISTRYINDEX, it->second.second);
    timers_.erase(it);
    return true;
}
