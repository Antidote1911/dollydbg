#include "lualab.h"

#include "analysis.hpp"
#include "crack.h"
#include "debugger.hpp"
#include "emulation.h"
#include "i18n.hpp"
#include "labquery.h"
#include "process.hpp"

#include <QElapsedTimer>

#include <algorithm>
#include <atomic>
#include <string>

extern "C" {
#include <lauxlib.h>
#include <lua.h>
}

using namespace cm;

namespace {

Workspace* gWorkspace(lua_State* L) { return static_cast<Workspace*>(lua_touserdata(L, lua_upvalueindex(1))); }
using Extend = void (*)();
Extend gExtend = nullptr;

// lab.input, lab.length, lab.output : place de l'entrée, de sa longueur et du tampon de sortie parmi les arguments.
const char kInput = 0, kLength = 0, kOutput = 0;
bool isMark(lua_State* L, int i, const char& mark) { return lua_islightuserdata(L, i) && lua_touserdata(L, i) == &mark; }

// Les fonctions rendent leurs erreurs par 'error' : lua_error() saute les destructeurs C++, il n'est appelé
// qu'une fois tous les objets détruits.
using Body = int (*)(lua_State*, Workspace&, std::string&);
template <Body F>
int guarded(lua_State* L)
{
    int results = 0;
    bool failed = false;
    {
        std::string error;
        results = F(L, *gWorkspace(L), error);
        failed = !error.empty();
        if (failed) lua_pushlstring(L, error.data(), error.size());
    }
    return failed ? lua_error(L) : results;
}

std::string filled(const char* text, const std::string& a)
{
    std::string s = text;
    if (const auto p = s.find("%s"); p != std::string::npos) s.replace(p, 2, a);
    return s;
}

std::optional<uint64_t> addressAt(lua_State* L, int i, Workspace& ws, std::string& error)
{
    if (lua_isinteger(L, i)) return static_cast<uint64_t>(lua_tointeger(L, i));
    if (lua_type(L, i) == LUA_TSTRING) {
        const std::string text = lua_tostring(L, i);
        if (const auto a = labquery::resolve(ws, QString::fromStdString(text))) return a;
        error = filled(T("lab : « %s » n'est ni un nom connu ni une adresse"), text);
    } else {
        error = T("lab : une adresse ou un nom est attendu");
    }
    return std::nullopt;
}

// Chaîne (octets) ou table d'octets.
std::optional<std::vector<uint8_t>> bytesAt(lua_State* L, int i)
{
    if (lua_type(L, i) == LUA_TSTRING) {
        size_t n = 0;
        const char* s = lua_tolstring(L, i, &n);
        return std::vector<uint8_t>(s, s + n);
    }
    if (!lua_istable(L, i)) return std::nullopt;
    i = lua_absindex(L, i);
    std::vector<uint8_t> out;
    const auto n = std::min<size_t>(lua_rawlen(L, i), Lab::kBuffer);
    for (size_t k = 1; k <= n; ++k) {
        lua_rawgeti(L, i, lua_Integer(k));
        const bool ok = lua_isinteger(L, -1);
        out.push_back(static_cast<uint8_t>(lua_tointeger(L, -1)));
        lua_pop(L, 1);
        if (!ok) return std::nullopt;
    }
    return out;
}

double numberField(lua_State* L, int table, const char* key, double fallback)
{
    if (!lua_istable(L, table)) return fallback;
    lua_getfield(L, table, key);
    const double v = lua_isnumber(L, -1) ? lua_tonumber(L, -1) : fallback;
    lua_pop(L, 1);
    return v;
}

void setInteger(lua_State* L, const char* key, uint64_t v)
{
    lua_pushinteger(L, static_cast<lua_Integer>(v));
    lua_setfield(L, -2, key);
}

void setBoolean(lua_State* L, const char* key, bool v)
{
    lua_pushboolean(L, v);
    lua_setfield(L, -2, key);
}

void setBytes(lua_State* L, const char* key, const std::vector<uint8_t>& v)
{
    lua_pushlstring(L, reinterpret_cast<const char*>(v.data()), v.size());
    lua_setfield(L, -2, key);
}

const char* statusName(LabEnd end)
{
    switch (end) {
    case LabEnd::Returned: return "returned";
    case LabEnd::Crashed: return "crashed";
    case LabEnd::Blocked: return "blocked";
    case LabEnd::Shared: return "shared";
    case LabEnd::Timeout: return "timeout";
    case LabEnd::Lost: break;
    }
    return "lost";
}

// {status, result, signal, fault, pc, syscall}
void pushOutcome(lua_State* L, const LabOutcome& o)
{
    lua_createtable(L, 0, 8);
    lua_pushstring(L, statusName(o.end));
    lua_setfield(L, -2, "status");
    if (o.end == LabEnd::Returned) setInteger(L, "result", o.result);
    if (o.pc) setInteger(L, "pc", o.pc);
    if (o.end == LabEnd::Crashed) {
        lua_pushstring(L, labquery::signalName(o.signal).toUtf8().constData());
        lua_setfield(L, -2, "signal");
        setInteger(L, "fault", o.fault);
    }
    if (o.end == LabEnd::Blocked) {
        lua_pushstring(L, o.syscallName.c_str());
        lua_setfield(L, -2, "syscall");
    }
}

// options : rang de la table d'options (stack = vrai : programme 32 bits, aucun argument en registre) ; 0 : aucune.
std::unique_ptr<Lab> open(lua_State* L, int options, Workspace& ws, std::string& error)
{
    auto* dbg = ws.isOpen() ? ws.debugger() : nullptr;
    if (!dbg) {
        error = T("Le programme doit être arrêté sous le débogueur.");
        return nullptr;
    }
    auto lab = Lab::create(*dbg, &error);
    if (!lab && error.empty()) error = T("Impossible de préparer le double du programme.");
    if (lab && options && lua_istable(L, options)) {
        lua_getfield(L, options, "stack");
        lab->setStackOnly(lua_toboolean(L, -1));
        lua_pop(L, 1);
    }
    return lab;
}

// Limite de durée : option timeout (secondes), 30 par défaut. L'interface attend pendant l'expérience.
class Limit {
public:
    Limit(lua_State* L, int options) : ms_(static_cast<qint64>(std::clamp(numberField(L, options, "timeout", 30), 0.01, 3600.0) * 1000)) { clock_.start(); }
    ~Limit()
    {
        if (gExtend) gExtend();
    }
    LabProgress progress()
    {
        return [this](double) { return !(late_ = late_ || clock_.elapsed() > ms_); };
    }
    bool late() const { return late_; }
    int milliseconds(int most) const { return int(std::min<qint64>(ms_, most)); }

private:
    QElapsedTimer clock_;
    qint64 ms_;
    bool late_ = false;
};

// lab.call(f[, {arguments}[, {timeout = s, out = octets, stack = vrai : 32 bits, rien en registres}]]) : un texte est passé par l'adresse d'une copie.
int call(lua_State* L, Workspace& ws, std::string& error)
{
    const auto f = addressAt(L, 1, ws, error);
    if (!f) return 0;
    if (!lua_isnoneornil(L, 2) && !lua_istable(L, 2)) return error = T("lab.call : les arguments sont attendus dans une table"), 0;
    Limit limit(L, 3);
    const auto lab = open(L, 3, ws, error);
    if (!lab) return 0;
    LabRun run;
    run.call = LabCall{*f, {}, labquery::abiAt(ws, *f)};
    run.limits.milliseconds = limit.milliseconds(3600000);
    const size_t outSize = size_t(std::clamp(numberField(L, 3, "out", 256), 1.0, double(Lab::kBuffer)));
    uint64_t at = lab->input();
    std::vector<std::pair<int, size_t>> buffers; // argument (0 : sortie), rang dans run.read
    const lua_Integer n = lua_istable(L, 2) ? lua_Integer(lua_rawlen(L, 2)) : 0;
    for (lua_Integer i = 1; i <= n; ++i) {
        lua_rawgeti(L, 2, i);
        bool ok = true;
        if (lua_isinteger(L, -1)) run.call->args.push_back(uint64_t(lua_tointeger(L, -1)));
        else if (lua_isboolean(L, -1)) run.call->args.push_back(lua_toboolean(L, -1));
        else if (isMark(L, -1, kOutput)) {
            run.call->args.push_back(lab->output());
            buffers.push_back({0, run.read.size()});
            run.read.push_back({lab->output(), outSize});
        } else if (const auto b = bytesAt(L, -1); b && at + b->size() + 0x100 < lab->output()) {
            run.call->args.push_back(at);
            run.writes.push_back({at, *b});
            buffers.push_back({int(i), run.read.size()});
            run.read.push_back({at, b->size()});
            at += (b->size() + 0x100) & ~size_t(0xF);
        } else ok = false;
        lua_pop(L, 1);
        if (!ok) return error = filled(T("lab.call : argument %s : entier, texte, table d'octets ou lab.output attendu"), std::to_string(i)), 0;
    }
    const LabOutcome o = lab->run(run);
    pushOutcome(L, o);
    lua_newtable(L); // buffers[i] : contenu final du texte passé en i-ième argument
    for (const auto& [arg, k] : buffers) {
        if (k >= o.memory.size()) continue;
        if (arg) {
            lua_pushlstring(L, reinterpret_cast<const char*>(o.memory[k].data()), o.memory[k].size());
            lua_rawseti(L, -2, arg);
        } else {
            lua_pushvalue(L, -2);
            setBytes(L, "output", o.memory[k]);
            lua_pop(L, 1);
        }
    }
    lua_setfield(L, -2, "buffers");
    return 1;
}

// lab.whatIf({registers = {rax = 1}, memory = {[a] = octets}, stop = a, read = {{a, n}…}, texts = true, timeout = s}) :
// continue depuis l'arrêt dans un double, jusqu'au retour de la fonction (ou 'stop', si le programme y passe avant).
// texts : textes écrits pendant l'essai, {{address, text, wide}…}.
int whatIf(lua_State* L, Workspace& ws, std::string& error)
{
    if (!lua_istable(L, 1)) return error = T("lab.whatIf : une table est attendue"), 0;
    Limit limit(L, 1);
    LabRun run;
    run.limits.milliseconds = limit.milliseconds(3600000);
    lua_getfield(L, 1, "registers");
    if (lua_istable(L, -1)) {
        lua_pushnil(L);
        while (lua_next(L, -2)) {
            const std::string name = lua_type(L, -2) == LUA_TSTRING ? lua_tostring(L, -2) : "";
            const auto family = labquery::generalRegister(ws, name);
            if (!family || !lua_isinteger(L, -1))
                return error = filled(T("lab.whatIf : registre « %s » : nom entier (rax…r15, ou eax…esp en 32 bits) et valeur entière attendus"), name), 0;
            run.registers.push_back({*family, uint64_t(lua_tointeger(L, -1))});
            lua_pop(L, 1);
        }
    }
    lua_pop(L, 1);
    lua_getfield(L, 1, "memory");
    if (lua_istable(L, -1)) {
        lua_pushnil(L);
        while (lua_next(L, -2)) {
            const auto a = addressAt(L, -2, ws, error);
            if (!a) return 0;
            const auto b = bytesAt(L, -1);
            if (!b) return error = T("lab.whatIf : des octets sont attendus en mémoire (texte ou table ; string.pack(\"<i4\", 5) pour un entier)"), 0;
            run.writes.push_back({*a, *b});
            lua_pop(L, 1);
        }
    }
    lua_pop(L, 1);
    lua_getfield(L, 1, "stop");
    if (lua_isnil(L, -1)) {
        const auto back = labquery::returnAddress(ws);
        if (!back) return error = T("La pile d'appels ne donne pas l'adresse où la fonction revient."), 0;
        run.until = *back;
    } else {
        const auto a = addressAt(L, -1, ws, error);
        if (!a) return 0;
        run.until = *a;
        run.orUntil = labquery::returnAddress(ws).value_or(0);
    }
    lua_pop(L, 1);
    lua_getfield(L, 1, "texts");
    run.changes = lua_toboolean(L, -1);
    lua_pop(L, 1);
    lua_getfield(L, 1, "read");
    if (lua_istable(L, -1))
        for (lua_Integer i = 1, n = lua_Integer(lua_rawlen(L, -1)); i <= n; ++i) {
            lua_rawgeti(L, -1, i);
            if (!lua_istable(L, -1)) return error = T("lab.whatIf : read attend des couples {adresse, taille}"), 0;
            lua_rawgeti(L, -1, 1);
            lua_rawgeti(L, -2, 2);
            const auto a = addressAt(L, -2, ws, error);
            if (!a) return 0;
            run.read.push_back({*a, size_t(std::clamp<lua_Integer>(lua_tointeger(L, -1), 0, lua_Integer(Lab::kBuffer)))});
            lua_pop(L, 3);
        }
    lua_pop(L, 1);
    const auto lab = open(L, 0, ws, error);
    if (!lab) return 0;
    const LabOutcome o = lab->run(run);
    pushOutcome(L, o);
    lua_createtable(L, int(o.memory.size()), 0);
    for (size_t i = 0; i < o.memory.size(); ++i) {
        lua_pushlstring(L, reinterpret_cast<const char*>(o.memory[i].data()), o.memory[i].size());
        lua_rawseti(L, -2, lua_Integer(i + 1));
    }
    lua_setfield(L, -2, "memory");
    if (run.changes) {
        const auto texts = labTexts(o);
        lua_createtable(L, int(texts.size()), 0);
        for (size_t i = 0; i < texts.size(); ++i) {
            lua_createtable(L, 0, 3);
            setInteger(L, "address", texts[i].address);
            lua_pushlstring(L, texts[i].text.data(), texts[i].text.size());
            lua_setfield(L, -2, "text");
            setBoolean(L, "wide", texts[i].wide);
            lua_rawseti(L, -2, lua_Integer(i + 1));
        }
        lua_setfield(L, -2, "texts");
    }
    return 1;
}

// lab.formula(f[, nombre d'arguments[, {timeout = s}]]) → formule ou nil, {bits, linear, avalanche, checks, status…}
int formula(lua_State* L, Workspace& ws, std::string& error)
{
    const auto a = addressAt(L, 1, ws, error);
    if (!a) return 0;
    const lua_Integer n = lua_isnoneornil(L, 2) ? 1 : lua_tointeger(L, 2);
    if (n < 1 || n > 3) return error = T("lab.formula : 1, 2 ou 3 arguments"), 0;
    Limit limit(L, 3);
    const auto lab = open(L, 3, ws, error);
    if (!lab) return 0;
    const auto t = labquery::target(ws, *a);
    const LabLaw law = labFormula(*lab, t.start, int(n), labConstants(*lab, t.start, t.end - t.start), t.abi, limit.progress());
    if (law.end == LabEnd::Returned && !law.formula.text.empty()) lua_pushstring(L, law.formula.text.c_str());
    else lua_pushnil(L);
    if (law.end != LabEnd::Returned) {
        pushOutcome(L, law.failure);
    } else {
        lua_createtable(L, 0, 6);
        lua_pushstring(L, limit.late() ? "interrupted" : "returned");
        lua_setfield(L, -2, "status");
        setInteger(L, "bits", uint64_t(law.formula.bits));
        setInteger(L, "checks", law.formula.checks);
        setBoolean(L, "linear", law.formula.linear);
        lua_pushnumber(L, law.formula.avalanche);
        lua_setfield(L, -2, "avalanche");
    }
    return 2;
}

// lab.influence(f, entrée[, {args = {lab.input, lab.length, lab.output}, mark = bool, timeout = s}])
// lab.influence({address = a, size = n, stop = a, mark = bool, timeout = s}) : depuis l'arrêt.
int influence(lua_State* L, Workspace& ws, std::string& error)
{
    const bool here = lua_istable(L, 1);
    const int options = here ? 1 : 3;
    Limit limit(L, options);
    LabRun run;
    uint64_t address = 0;
    size_t size = 0;
    std::vector<uint8_t> input;
    if (here) {
        lua_getfield(L, 1, "address");
        const auto a = addressAt(L, -1, ws, error);
        if (!a) return 0;
        address = *a;
        size = size_t(std::clamp(numberField(L, 1, "size", 16), 1.0, 1024.0));
        lua_getfield(L, 1, "stop");
        const auto stop = lua_isnil(L, -1) ? labquery::returnAddress(ws) : addressAt(L, -1, ws, error);
        if (!stop) {
            if (error.empty()) error = T("La pile d'appels ne donne pas l'adresse où la fonction revient.");
            return 0;
        }
        run.until = *stop;
        run.orUntil = labquery::returnAddress(ws).value_or(0);
        lua_pop(L, 2);
    } else {
        const auto f = addressAt(L, 1, ws, error);
        if (!f) return 0;
        const auto b = bytesAt(L, 2);
        if (!b || b->empty() || b->size() > 1024) return error = T("lab.influence : entrée de 1 à 1024 octets attendue"), 0;
        input = *b;
        size = input.size();
        run.call = LabCall{*f, {}, labquery::abiAt(ws, *f)};
    }
    const auto lab = open(L, 3, ws, error);
    if (!lab) return 0;
    if (!here) {
        address = lab->input();
        run.writes.push_back({address, input});
        if (lua_istable(L, 3)) lua_getfield(L, 3, "args");
        else lua_pushnil(L);
        if (lua_istable(L, -1)) {
            for (lua_Integer i = 1, n = lua_Integer(lua_rawlen(L, -1)); i <= n; ++i) {
                lua_rawgeti(L, -1, i);
                if (isMark(L, -1, kInput)) run.call->args.push_back(address);
                else if (isMark(L, -1, kLength)) run.call->args.push_back(size);
                else if (isMark(L, -1, kOutput)) run.call->args.push_back(lab->output());
                else if (lua_isinteger(L, -1)) run.call->args.push_back(uint64_t(lua_tointeger(L, -1)));
                else return error = T("lab.influence : args attend lab.input, lab.length, lab.output ou des entiers"), 0;
                lua_pop(L, 1);
            }
        } else {
            run.call->args = {address, size, lab->output()};
        }
        lua_pop(L, 1);
        run.read = {{lab->output(), std::max<size_t>(64, size * 2)}};
    }
    const auto map = labInfluence(*lab, run, address, size, limit.progress());
    if (!map) return error = limit.late() ? T("lab : expérience interrompue (timeout)") : T("L'exécution de référence n'a pas pu être suivie."), 0;
    if (lua_istable(L, options)) {
        lua_getfield(L, options, "mark");
        if (lua_toboolean(L, -1)) ws.setLabMarks(labquery::marks(*map));
        lua_pop(L, 1);
    }
    lua_createtable(L, int(map->bytes.size()), 0);
    for (const LabInfluence& b : map->bytes) {
        lua_createtable(L, 0, 8);
        setInteger(L, "index", b.index);
        setInteger(L, "value", b.value);
        if (b.readAt) setInteger(L, "readAt", b.readAt);
        if (b.effectAt) setInteger(L, "effectAt", b.effectAt);
        if (b.branchAt) setInteger(L, "branchAt", b.branchAt);
        setBoolean(L, "changesResult", b.changesResult);
        lua_createtable(L, int(b.touched.size()), 0);
        for (size_t i = 0; i < b.touched.size(); ++i) {
            lua_pushinteger(L, lua_Integer(b.touched[i]));
            lua_rawseti(L, -2, lua_Integer(i + 1));
        }
        lua_setfield(L, -2, "touched");
        pushOutcome(L, b.outcome);
        lua_setfield(L, -2, "outcome");
        lua_rawseti(L, -2, lua_Integer(b.index + 1));
    }
    pushOutcome(L, map->base);
    return 2;
}

// lab.climb(f[, {length = n, alphabet = "…", timeout = s}]) → entrée trouvée ou nil, {found, length, changed}
int climb(lua_State* L, Workspace& ws, std::string& error)
{
    const auto a = addressAt(L, 1, ws, error);
    if (!a) return 0;
    Limit limit(L, 2);
    std::vector<uint8_t> alphabet;
    if (lua_istable(L, 2)) {
        lua_getfield(L, 2, "alphabet");
        if (const auto b = bytesAt(L, -1)) alphabet = *b;
        lua_pop(L, 1);
    }
    if (alphabet.empty())
        for (int c = 32; c < 127; ++c) alphabet.push_back(uint8_t(c));
    const auto lab = open(L, 2, ws, error);
    if (!lab) return 0;
    const auto t = labquery::target(ws, *a);
    const auto length = size_t(std::clamp(numberField(L, 2, "length", 0), 0.0, 256.0));
    const auto c = labClimb(*lab, t.start, t.start, t.end, length, alphabet, t.abi, limit.progress());
    if (!c) return error = limit.late() ? T("lab : expérience interrompue (timeout)") : T("La fonction n'a pas pu être exécutée dans un double."), 0;
    const auto found = std::count(c->decided.begin(), c->decided.end(), true);
    if (found) lua_pushlstring(L, reinterpret_cast<const char*>(c->input.data()), c->input.size());
    else lua_pushnil(L);
    lua_createtable(L, 0, 3);
    setInteger(L, "found", uint64_t(found));
    setInteger(L, "length", c->input.size());
    setBoolean(L, "changed", c->resultChanged);
    return 2;
}

// lab.compare(f[, entrée[, {as = "QString" | "std::string", timeout = s}]])
// lab.compare({address = a, size = n, stop = a, timeout = s}) : depuis l'arrêt ; a : des octets, ou un QString, un std::string.
// → {{address, value, expected, offset, length, solved}…}, entrée qui passe, change
int compare(lua_State* L, Workspace& ws, std::string& error)
{
    const bool here = lua_istable(L, 1);
    const int options = here ? 1 : 3;
    Limit limit(L, options);
    LabCompareSetup setup;
    std::vector<uint8_t> input{'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'};
    labquery::InputForm form = labquery::InputForm::Buffer;
    labquery::Target t;
    std::optional<CpuRegisters> regs;
    if (here) {
        regs = ws.debugger() && ws.stopped() ? ws.debugger()->registers(ws.debugger()->currentThread()) : std::nullopt;
        if (!regs) return error = T("lab : le programme doit être arrêté"), 0;
        lua_getfield(L, 1, "address");
        const auto a = addressAt(L, -1, ws, error);
        if (!a) return 0;
        setup.address = *a;
        input.resize(size_t(std::clamp(numberField(L, 1, "size", 16), 1.0, 1024.0)));
        const auto back = labquery::returnAddress(ws);
        lua_getfield(L, 1, "stop");
        const auto stop = lua_isnil(L, -1) ? back : addressAt(L, -1, ws, error);
        if (!stop) {
            if (error.empty()) error = T("La pile d'appels ne donne pas l'adresse où la fonction revient.");
            return 0;
        }
        setup.run.until = *stop;
        setup.run.orUntil = back.value_or(0);
        lua_pop(L, 2);
        t = labquery::target(ws, regs->rip);
    } else {
        const auto a = addressAt(L, 1, ws, error);
        if (!a) return 0;
        if (!lua_isnoneornil(L, 2)) {
            const auto b = bytesAt(L, 2);
            if (!b || b->empty() || b->size() > 1024) return error = T("lab.compare : entrée de 1 à 1024 octets attendue"), 0;
            input = *b;
        }
        if (lua_istable(L, 3)) {
            lua_getfield(L, 3, "as");
            const std::string as = lua_type(L, -1) == LUA_TSTRING ? lua_tostring(L, -1) : "";
            if (as == "QString") form = labquery::InputForm::QtString;
            else if (as == "std::string") form = labquery::InputForm::StdString;
            else if (!as.empty() || !lua_isnil(L, -1)) return error = T("lab.compare : as attend \"QString\" ou \"std::string\""), 0;
            lua_pop(L, 1);
        }
        t = labquery::target(ws, *a);
    }
    labquery::comparisonScope(ws, t, setup);
    const auto lab = open(L, options, ws, error);
    if (!lab) return 0;
    if (here) {
        if (auto s = labFindString(*lab, *regs, setup.address)) {
            setup.address = s->data;
            setup.unit = s->unit;
            setup.refs = std::move(s->refs);
            input = std::move(s->bytes);
        } else if (!lab->read(setup.address, input.data(), input.size())) {
            return error = T("lab : adresse illisible"), 0;
        }
        setup.input = input;
    } else if (form != labquery::InputForm::Buffer) {
        labquery::buildString(*lab, setup, t.start, t.abi, input, form);
    } else {
        setup.address = lab->input();
        setup.input = input;
        setup.lengthArgument = 1;
        setup.run.call = LabCall{t.start, {lab->input(), input.size(), lab->output()}, t.abi};
    }
    const auto c = labCompare(*lab, setup, limit.progress());
    if (!c) return error = limit.late() ? T("lab : expérience interrompue (timeout)") : T("La fonction n'a pas pu être exécutée dans un double."), 0;
    lua_createtable(L, int(c->list.size()), 0);
    for (size_t i = 0; i < c->list.size(); ++i) {
        const LabComparison& x = c->list[i];
        lua_createtable(L, 0, 6);
        setInteger(L, "address", x.at);
        if (x.length) {
            setInteger(L, "length", uint64_t(x.expected[0]) | uint64_t(x.expected[1]) << 8);
        } else {
            setBytes(L, "value", labNarrow(x.value, c->unit));
            setBytes(L, "expected", labNarrow(x.expected, c->unit));
            if (x.offset) setInteger(L, "offset", *x.offset);
            setBoolean(L, "solved", x.offset || x.solved);
        }
        lua_rawseti(L, -2, lua_Integer(i + 1));
    }
    const auto shown = labquery::shownInput(*c);
    lua_pushlstring(L, reinterpret_cast<const char*>(shown.data()), shown.size());
    lua_pushboolean(L, c->resultChanged);
    return 3;
}

// lab.find({{entrée, résultat}…}[, {module = a, extra = {…}, timeout = s}]) → {{address, name, args, where}…}, complet
int find(lua_State* L, Workspace& ws, std::string& error)
{
    std::vector<LabExample> examples;
    if (lua_istable(L, 1))
        for (lua_Integer i = 1, n = lua_Integer(lua_rawlen(L, 1)); i <= n; ++i) {
            lua_rawgeti(L, 1, i);
            LabExample e;
            bool ok = lua_istable(L, -1);
            for (int k = 1; ok && k <= 2; ++k) {
                LabValue& v = k == 1 ? e.in : e.out;
                lua_rawgeti(L, -1, k);
                if ((v.number = lua_isinteger(L, -1))) v.value = uint64_t(lua_tointeger(L, -1));
                else if (const auto b = bytesAt(L, -1); b && !b->empty()) v.bytes = *b;
                else ok = false;
                lua_pop(L, 1);
            }
            lua_pop(L, 1);
            if (!ok || (!examples.empty() && (e.in.number != examples[0].in.number || e.out.number != examples[0].out.number))) {
                examples.clear();
                break;
            }
            examples.push_back(std::move(e));
        }
    if (examples.empty()) return error = T("lab.find : des exemples {entrée, résultat} de même nature sont attendus (entier ou texte)"), 0;
    Limit limit(L, 2);
    const auto main = ws.isOpen() ? ws.process().mainModule() : std::nullopt;
    auto base = main ? std::optional(main->base) : std::nullopt;
    std::vector<uint64_t> extra;
    if (lua_istable(L, 2)) {
        lua_getfield(L, 2, "module");
        if (!lua_isnil(L, -1) && !(base = addressAt(L, -1, ws, error))) return 0;
        lua_getfield(L, 2, "extra");
        if (lua_istable(L, -1))
            for (lua_Integer i = 1, n = lua_Integer(lua_rawlen(L, -1)); i <= n; ++i) {
                lua_rawgeti(L, -1, i);
                extra.push_back(uint64_t(lua_tointeger(L, -1)));
                lua_pop(L, 1);
            }
        lua_pop(L, 2);
    }
    const auto an = base ? ws.analysis(*base) : nullptr;
    if (!an) return error = T("lab.find : ce module n'est pas (encore) analysé"), 0;
    const auto lab = open(L, 2, ws, error);
    if (!lab) return 0;
    const auto found = labFindFunctions(*lab, labquery::candidates(*an), examples, extra, labquery::abiAt(ws, an->module.base), limit.progress());
    lua_createtable(L, int(found.size()), 0);
    for (size_t i = 0; i < found.size(); ++i) {
        const LabMatch& m = found[i];
        lua_createtable(L, 0, 4);
        setInteger(L, "address", m.function);
        lua_pushstring(L, labquery::place(ws, m.function).toUtf8().constData());
        lua_setfield(L, -2, "name");
        static const char* const places[] = {"result", "swapped", "output", "inplace", "pointed"};
        lua_pushstring(L, places[size_t(m.where)]);
        lua_setfield(L, -2, "where");
        lua_createtable(L, int(m.args.size()), 0);
        for (size_t k = 0; k < m.args.size(); ++k) {
            const auto& [kind, v] = m.args[k];
            if (kind == LabArg::Constant) lua_pushinteger(L, lua_Integer(v));
            else lua_pushstring(L, kind == LabArg::Input ? "input" : kind == LabArg::Length ? "length" : "output");
            lua_rawseti(L, -2, lua_Integer(k + 1));
        }
        lua_setfield(L, -2, "args");
        lua_rawseti(L, -2, lua_Integer(i + 1));
    }
    lua_pushboolean(L, !limit.late());
    return 2;
}

// lab.emulate(f[, {arguments}[, {registers = {ecx = 1}, steps = n}]]) → {status, result, text, texts, output, buffers…} :
// sans débogueur ni système, d'après la description des instructions (emulation.h).
int emulateCall(lua_State* L, Workspace& ws, std::string& error)
{
    const auto f = addressAt(L, 1, ws, error);
    if (!f) return 0;
    if (!ws.isOpen()) return error = T("aucun processus ouvert"), 0;
    if (!lua_isnoneornil(L, 2) && !lua_istable(L, 2)) return error = T("lab.emulate : les arguments sont attendus dans une table"), 0;
    QList<EmulatedArgument> args;
    std::vector<lua_Integer> texts; // arguments passés par l'adresse d'une copie
    for (lua_Integer i = 1, n = lua_istable(L, 2) ? lua_Integer(lua_rawlen(L, 2)) : 0; i <= n; ++i) {
        lua_rawgeti(L, 2, i);
        EmulatedArgument a;
        bool ok = true;
        if (lua_isinteger(L, -1)) a.value = uint64_t(lua_tointeger(L, -1));
        else if (lua_isboolean(L, -1)) a.value = uint64_t(lua_toboolean(L, -1));
        else if (isMark(L, -1, kOutput)) a.kind = EmulatedArgument::Output;
        else if (const auto b = bytesAt(L, -1)) {
            a.kind = EmulatedArgument::Bytes;
            a.bytes = QByteArray(reinterpret_cast<const char*>(b->data()), qsizetype(b->size()));
        } else ok = false;
        lua_pop(L, 1);
        if (!ok) return error = filled(T("lab.emulate : argument %s : entier, texte, table d'octets ou lab.output attendu"), std::to_string(i)), 0;
        args.append(a);
    }
    QList<std::pair<QString, uint64_t>> registers;
    if (lua_istable(L, 3)) {
        lua_getfield(L, 3, "registers");
        if (lua_istable(L, -1))
            for (lua_pushnil(L); lua_next(L, -2); lua_pop(L, 1)) {
                const std::string name = lua_type(L, -2) == LUA_TSTRING ? lua_tostring(L, -2) : "";
                if (!labquery::generalRegister(ws, name) || !lua_isinteger(L, -1)) return error = filled(T("lab.emulate : registre « %s » : nom entier et valeur entière attendus"), name), 0;
                registers.append({QString::fromStdString(name), uint64_t(lua_tointeger(L, -1))});
            }
        lua_pop(L, 1);
    }
    const EmulatedRun r = Emulation(ws.process(), ws.symbols(), *f).call(*f, args, registers, uint64_t(std::clamp(numberField(L, 3, "steps", 2e7), 1.0, 1e10)));
    if (gExtend) gExtend();
    auto text = [&](const char* key, const QString& s) {
        lua_pushstring(L, s.toUtf8().constData());
        lua_setfield(L, -2, key);
    };
    lua_createtable(L, 0, 10);
    text("status", r.status);
    setInteger(L, "steps", r.steps);
    if (r.returned()) {
        setInteger(L, "result", r.result);
        if (!r.text.isEmpty()) text("text", r.text);
    } else {
        text("error", r.explanation());
        if (r.pc) setInteger(L, "pc", r.pc);
        if (r.at) setInteger(L, "fault", r.at);
    }
    lua_createtable(L, int(r.texts.size()), 0);
    for (qsizetype i = 0; i < r.texts.size(); ++i) {
        lua_createtable(L, 0, 3);
        setInteger(L, "address", r.texts[i].address);
        text("text", r.texts[i].text);
        text("place", r.texts[i].place);
        lua_rawseti(L, -2, lua_Integer(i + 1));
    }
    lua_setfield(L, -2, "texts");
    if (!r.outputs.isEmpty()) {
        const QByteArray& b = r.outputs.first().second;
        lua_pushlstring(L, b.constData(), size_t(b.size()));
        lua_setfield(L, -2, "output");
    }
    lua_createtable(L, int(r.changes.size()), 0); // mémoire que la fonction aurait changée : adresse → octets
    for (const auto& [at, bytes] : r.changes) {
        lua_pushlstring(L, bytes.constData(), size_t(bytes.size()));
        lua_rawseti(L, -2, lua_Integer(at));
    }
    lua_setfield(L, -2, "changes");
    return 1;
}

// lab.solve(f[, {size = n, start = texte, printable = vrai, goal = a, avoid = {a…}, args = {…, "input", …}, runs = n,
// bits = 32, timeout = s}]) → {status, input, runs, steps, lost, stops} : entrée qui fait rendre autre chose que 0 à f (ou
// qui mène à goal), trouvée par le solveur, sans faire avancer le programme. f reçoit l'adresse d'un texte terminé par un zéro.
int solve(lua_State* L, Workspace& ws, std::string& error)
{
    const auto f = addressAt(L, 1, ws, error);
    if (!f) return 0;
    if (!ws.isOpen()) return error = T("aucun processus ouvert"), 0;
    if (!Emulation::solverBuilt()) return error = T("lab.solve : ce DollyDbg a été compilé sans le solveur (Z3)"), 0;
    if (!lua_isnoneornil(L, 2) && !lua_istable(L, 2)) return error = T("lab.solve : les options sont attendues dans une table"), 0;
    SolveOptions o;
    o.size = int(std::clamp(numberField(L, 2, "size", 32), 1.0, 1024.0));
    o.runs = int(std::clamp(numberField(L, 2, "runs", 500), 1.0, 100000.0));
    o.resultBits = int(std::clamp(numberField(L, 2, "bits", 32), 8.0, 64.0));
    o.ms = int(std::clamp(numberField(L, 2, "timeout", 30), 0.1, 3600.0) * 1000);
    if (lua_istable(L, 2)) {
        lua_getfield(L, 2, "printable");
        if (lua_isboolean(L, -1)) o.printable = lua_toboolean(L, -1);
        lua_pop(L, 1);
        lua_getfield(L, 2, "start");
        if (const auto b = lua_isnil(L, -1) ? std::nullopt : bytesAt(L, -1)) o.start = QByteArray(reinterpret_cast<const char*>(b->data()), qsizetype(b->size()));
        lua_pop(L, 1);
        lua_getfield(L, 2, "goal");
        if (!lua_isnil(L, -1)) {
            const auto g = addressAt(L, -1, ws, error);
            if (!g) return 0;
            o.goal = *g;
        }
        lua_pop(L, 1);
        lua_getfield(L, 2, "avoid");
        if (lua_istable(L, -1))
            for (lua_Integer i = 1, n = lua_Integer(lua_rawlen(L, -1)); i <= n; ++i) {
                lua_rawgeti(L, -1, i);
                const auto a = addressAt(L, -1, ws, error);
                lua_pop(L, 1);
                if (!a) return 0;
                o.avoid.append(*a);
            }
        lua_pop(L, 1);
        lua_getfield(L, 2, "from");
        if (lua_isstring(L, -1)) {
            o.from = QString::fromUtf8(lua_tostring(L, -1));
            if (o.from != QLatin1String("stdin") && o.from != QLatin1String("argv") && o.from != QLatin1String("argument") &&
                o.from != QLatin1String("window") && o.from != QLatin1String("window-object")) {
                lua_pop(L, 1);
                return error = T("lab.solve : from vaut \"stdin\", \"argv\", \"argument\", \"window\" ou \"window-object\""), 0;
            }
        }
        lua_pop(L, 1);
        lua_getfield(L, 2, "success");
        if (lua_toboolean(L, -1)) {
            const auto an = ws.analysis(*f);
            if (!an) {
                lua_pop(L, 1);
                return error = T("module non analysé (Analyse › Analyser le module du CPU)"), 0;
            }
            const CrackMessages m = crackMessages(*an);
            o.wins = m.wins;
            o.losses = m.losses;
            if (o.wins.isEmpty()) {
                lua_pop(L, 1);
                return error = T("lab.solve : aucun message de réussite reconnu"), 0;
            }
        }
        lua_pop(L, 1);
        lua_getfield(L, 2, "args");
        if (lua_istable(L, -1)) {
            o.input = -1;
            for (lua_Integer i = 1, n = lua_Integer(lua_rawlen(L, -1)); i <= n; ++i) {
                lua_rawgeti(L, -1, i);
                if (lua_type(L, -1) == LUA_TSTRING && std::string_view(lua_tostring(L, -1)) == "input") {
                    o.input = int(i - 1);
                    o.args.append(0);
                } else if (lua_isinteger(L, -1)) {
                    o.args.append(uint64_t(lua_tointeger(L, -1)));
                } else {
                    lua_pop(L, 2);
                    return error = T("lab.solve : args attend des entiers et \"input\""), 0;
                }
                lua_pop(L, 1);
            }
            if (o.input < 0) {
                lua_pop(L, 1);
                return error = T("lab.solve : args doit contenir \"input\""), 0;
            }
        }
        lua_pop(L, 1);
    }
    o.thread = ws.threadBase();
    const SolveResult r = Emulation(ws.process(), ws.symbols(), *f).solve(*f, o);
    if (gExtend) gExtend();
    if (r.status == QLatin1String("error")) return error = r.error.toStdString(), 0;
    lua_createtable(L, 0, 7);
    lua_pushstring(L, r.status.toUtf8().constData());
    lua_setfield(L, -2, "status");
    if (r.solved()) {
        lua_pushlstring(L, r.input.constData(), size_t(r.input.size()));
        lua_setfield(L, -2, "input");
    }
    setInteger(L, "runs", uint64_t(r.runs));
    setInteger(L, "steps", r.steps);
    setInteger(L, "lost", r.lost);
    lua_createtable(L, 0, int(r.stops.size()));
    for (auto it = r.stops.begin(); it != r.stops.end(); ++it) {
        lua_pushinteger(L, it.value().toInt());
        lua_setfield(L, -2, it.key().toUtf8().constData());
    }
    lua_setfield(L, -2, "stops");
    return 1;
}

// lab.crack([{timeout = s, size = n}]) → {found, input, from, function, output, story = {…}} : le mot de passe du programme,
// trouvé et vérifié sans aide (crack.h).
int crackLua(lua_State* L, Workspace& ws, std::string& error)
{
    if (!lua_isnoneornil(L, 1) && !lua_istable(L, 1)) return error = T("lab.crack : les options sont attendues dans une table"), 0;
    CrackOptions o;
    o.ms = int(std::clamp(numberField(L, 1, "timeout", 120), 1.0, 3600.0) * 1000);
    o.size = int(std::clamp(numberField(L, 1, "size", 32), 1.0, 1024.0));
    const CrackResult r = crackProgram(ws, o);
    if (gExtend) gExtend();
    lua_createtable(L, 0, 6);
    lua_pushboolean(L, r.found);
    lua_setfield(L, -2, "found");
    if (r.found) {
        lua_pushlstring(L, r.input.constData(), size_t(r.input.size()));
        lua_setfield(L, -2, "input");
        lua_pushstring(L, r.from.toUtf8().constData());
        lua_setfield(L, -2, "from");
        setInteger(L, "function", r.function);
        lua_pushstring(L, r.output.toUtf8().constData());
        lua_setfield(L, -2, "output");
    }
    lua_createtable(L, int(r.story.size()), 0);
    for (qsizetype i = 0; i < r.story.size(); ++i) {
        lua_pushstring(L, r.story[i].toUtf8().constData());
        lua_rawseti(L, -2, lua_Integer(i + 1));
    }
    lua_setfield(L, -2, "story");
    return 1;
}

// lab.hiddenTexts([f]) → {{address, function, text, inlined}…} : textes produits par les appels de f et par son
// corps, ou par tout le programme. inlined : déchiffré sur place, 'address' est la fin de la boucle.
int hiddenTexts(lua_State* L, Workspace& ws, std::string& error)
{
    uint64_t function = 0;
    if (!lua_isnoneornil(L, 1)) {
        const auto f = addressAt(L, 1, ws, error);
        if (!f) return 0;
        function = *f;
    }
    const uint64_t place = function ? function : ws.defaultCodeAddress();
    const auto an = ws.analysis(place);
    if (!an) return error = T("module non analysé (Analyse › Analyser le module du CPU)"), 0;
    QString why;
    const std::atomic<bool> cancel{false};
    const auto found = Emulation(ws.process(), ws.symbols(), place).hiddenTexts(*an, function, cancel, why);
    if (gExtend) gExtend();
    if (!why.isEmpty()) return error = why.toStdString(), 0;
    lua_createtable(L, int(found.size()), 0);
    for (qsizetype i = 0; i < found.size(); ++i) {
        lua_createtable(L, 0, 4);
        lua_pushboolean(L, found[i].inlined);
        lua_setfield(L, -2, "inlined");
        setInteger(L, "address", found[i].call);
        setInteger(L, "function", found[i].function);
        lua_pushstring(L, found[i].text.toUtf8().constData());
        lua_setfield(L, -2, "text");
        lua_rawseti(L, -2, lua_Integer(i + 1));
    }
    return 1;
}

} // namespace

void openLabLibrary(lua_State* L, Workspace& ws, void (*extendDeadline)())
{
    gExtend = extendDeadline;
    static const luaL_Reg lab[] = {
        {"call", guarded<call>},           {"whatIf", guarded<whatIf>}, {"formula", guarded<formula>},
        {"influence", guarded<influence>}, {"climb", guarded<climb>},   {"compare", guarded<compare>}, {"find", guarded<find>},
        {"emulate", guarded<emulateCall>}, {"hiddenTexts", guarded<hiddenTexts>}, {"solve", guarded<solve>},
        {"crack", guarded<crackLua>},
        {nullptr, nullptr},
    };
    luaL_newlibtable(L, lab);
    lua_pushlightuserdata(L, &ws);
    luaL_setfuncs(L, lab, 1);
    for (const auto& [name, mark] : {std::pair{"input", &kInput}, std::pair{"length", &kLength}, std::pair{"output", &kOutput}}) {
        lua_pushlightuserdata(L, const_cast<char*>(mark));
        lua_setfield(L, -2, name);
    }
    lua_setglobal(L, "lab");
}
