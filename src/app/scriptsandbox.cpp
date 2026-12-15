#include "scriptsandbox.h"

#include <QString>
#include <QElapsedTimer>

#include <algorithm>
#include <cstdio>

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

extern "C" {
#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>
}

namespace {

struct Sandbox {
    const SandboxReader* read = nullptr;
    SandboxLimits limits;
    QElapsedTimer clock;
    size_t used = 0;
    std::string out;
    bool outputFull = false;
};

Sandbox& box(lua_State* L)
{
    void* ud = nullptr;
    lua_getallocf(L, &ud);
    return *static_cast<Sandbox*>(ud);
}

// Allocateur borné : un script ne peut pas épuiser la mémoire de DollyDbg.
void* allocate(void* ud, void* ptr, size_t old, size_t size)
{
    auto& b = *static_cast<Sandbox*>(ud);
    const size_t before = ptr ? old : 0;
    if (size == 0) {
        b.used -= before;
        std::free(ptr);
        return nullptr;
    }
    if (size > before && b.used + (size - before) > b.limits.memoryBytes) return nullptr;
    void* p = std::realloc(ptr, size);
    if (p) b.used = b.used - before + size;
    return p;
}

void hook(lua_State* L, lua_Debug*)
{
    auto& b = box(L);
    if (b.clock.elapsed() > b.limits.milliseconds) luaL_error(L, "stopped: the script ran longer than %d ms", b.limits.milliseconds);
}

void append(Sandbox& b, const std::string& text)
{
    if (b.outputFull) return;
    if (int(b.out.size() + text.size()) > b.limits.outputChars) {
        b.out.append(text, 0, size_t(std::max(0, b.limits.outputChars - int(b.out.size()))));
        b.out += "\n… (output truncated)";
        b.outputFull = true;
        return;
    }
    b.out += text;
}

// Adresse : entier, ou texte hexadécimal (« 0x7FC9FE287180 », « 7FC9FE287180 »).
uint64_t addressArg(lua_State* L, int i)
{
    if (lua_type(L, i) == LUA_TNUMBER) return static_cast<uint64_t>(luaL_checkinteger(L, i));
    const char* s = luaL_checkstring(L, i);
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    char* end = nullptr;
    const unsigned long long v = std::strtoull(s, &end, 16);
    if (!*s || (end && *end)) luaL_argerror(L, i, "address: an integer or a hexadecimal text");
    return v;
}

void readOrFail(lua_State* L, uint64_t a, void* buffer, size_t n)
{
    if (!(*box(L).read)(a, buffer, n)) luaL_error(L, "memory at 0x%s (%d bytes) is not readable", QString::number(a, 16).toUpper().toUtf8().constData(), int(n)); // %llX : pas en Lua 5.4
}

template <typename T>
int readT(lua_State* L)
{
    T v{};
    readOrFail(L, addressArg(L, 1), &v, sizeof v);
    lua_pushinteger(L, static_cast<lua_Integer>(v));
    return 1;
}

// readBytes(adresse, n) → table de n octets (indices 1..n), n ≤ 1 Mio.
int readBytes(lua_State* L)
{
    const uint64_t a = addressArg(L, 1);
    const lua_Integer n = luaL_checkinteger(L, 2);
    luaL_argcheck(L, n >= 0 && n <= (1 << 20), 2, "0 to 1048576 bytes");
    std::vector<uint8_t> data(static_cast<size_t>(n));
    if (n) readOrFail(L, a, data.data(), data.size());
    lua_createtable(L, int(n), 0);
    for (lua_Integer i = 0; i < n; ++i) {
        lua_pushinteger(L, data[size_t(i)]);
        lua_rawseti(L, -2, i + 1);
    }
    return 1;
}

// readString(adresse[, max = 256]) → texte jusqu'au premier octet nul.
int readString(lua_State* L)
{
    const uint64_t a = addressArg(L, 1);
    const lua_Integer max = luaL_optinteger(L, 2, 256);
    luaL_argcheck(L, max > 0 && max <= 65536, 2, "1 to 65536");
    std::string s;
    for (lua_Integer i = 0; i < max; ++i) {
        char c = 0;
        if (!(*box(L).read)(a + uint64_t(i), &c, 1) || c == 0) break;
        s += c;
    }
    lua_pushlstring(L, s.data(), s.size());
    return 1;
}

std::string text(lua_State* L, int i)
{
    size_t len = 0;
    const char* s = luaL_tolstring(L, i, &len);
    std::string r(s, len);
    lua_pop(L, 1);
    return r;
}

int print(lua_State* L)
{
    const int n = lua_gettop(L);
    std::string line;
    for (int i = 1; i <= n; ++i) {
        if (i > 1) line += '\t';
        line += text(L, i);
    }
    append(box(L), line + '\n');
    return 0;
}

// hex(valeur[, chiffres]) : « 7F » ; hex(table) : « 30 76 33 » (octets séparés par une espace).
int hex(lua_State* L)
{
    if (lua_istable(L, 1)) {
        std::string s;
        const lua_Integer n = luaL_len(L, 1);
        for (lua_Integer i = 1; i <= n; ++i) {
            lua_rawgeti(L, 1, i);
            char b[4];
            std::snprintf(b, sizeof b, "%02X", unsigned(lua_tointeger(L, -1) & 0xFF));
            lua_pop(L, 1);
            if (i > 1) s += ' ';
            s += b;
        }
        lua_pushstring(L, s.c_str());
        return 1;
    }
    const auto v = static_cast<unsigned long long>(luaL_checkinteger(L, 1));
    const int digits = int(luaL_optinteger(L, 2, 0));
    char b[40];
    std::snprintf(b, sizeof b, "%0*llX", std::clamp(digits, 0, 16), v);
    lua_pushstring(L, b);
    return 1;
}

// bytesToString(table) : octets en texte, « · » pour ce qui n'est pas imprimable.
int bytesToString(lua_State* L)
{
    luaL_checktype(L, 1, LUA_TTABLE);
    std::string s;
    const lua_Integer n = luaL_len(L, 1);
    for (lua_Integer i = 1; i <= n; ++i) {
        lua_rawgeti(L, 1, i);
        const auto c = static_cast<unsigned>(lua_tointeger(L, -1) & 0xFF);
        lua_pop(L, 1);
        if (c >= 0x20 && c < 0x7F) s += char(c);
        else s += "\xC2\xB7";
    }
    lua_pushstring(L, s.c_str());
    return 1;
}

int rol8(lua_State* L)
{
    const unsigned x = unsigned(luaL_checkinteger(L, 1)) & 0xFF, n = unsigned(luaL_checkinteger(L, 2)) & 7;
    lua_pushinteger(L, (x << n | x >> ((8 - n) & 7)) & 0xFF);
    return 1;
}

int ror8(lua_State* L)
{
    const unsigned x = unsigned(luaL_checkinteger(L, 1)) & 0xFF, n = unsigned(luaL_checkinteger(L, 2)) & 7;
    lua_pushinteger(L, (x >> n | x << ((8 - n) & 7)) & 0xFF);
    return 1;
}

// inv8(a) : inverse de a modulo 256 (a impair), pour défaire une multiplication sur un octet.
int inv8(lua_State* L)
{
    const unsigned a = unsigned(luaL_checkinteger(L, 1)) & 0xFF;
    luaL_argcheck(L, a & 1, 1, "only an odd byte has an inverse modulo 256");
    for (unsigned x = 1; x < 256; x += 2)
        if (((a * x) & 0xFF) == 1) {
            lua_pushinteger(L, x);
            return 1;
        }
    return 0;
}

} // namespace

QString runSandboxScript(const QString& code, const SandboxReader& read, const SandboxLimits& limits)
{
    Sandbox b;
    b.read = &read;
    b.limits = limits;
#if LUA_VERSION_NUM >= 505
    lua_State* L = lua_newstate(allocate, &b, 0);
#else
    lua_State* L = lua_newstate(allocate, &b);
#endif
    if (!L) return QStringLiteral("error: cannot start the script interpreter");
    // Bibliothèques sans effet hors du calcul : pas d'io, os, package, debug.
    static const luaL_Reg libs[] = {{LUA_GNAME, luaopen_base},       {LUA_TABLIBNAME, luaopen_table}, {LUA_STRLIBNAME, luaopen_string},
                                    {LUA_MATHLIBNAME, luaopen_math}, {LUA_UTF8LIBNAME, luaopen_utf8}, {nullptr, nullptr}};
    for (const luaL_Reg* lib = libs; lib->func; ++lib) {
        luaL_requiref(L, lib->name, lib->func, 1);
        lua_pop(L, 1);
    }
    for (const char* name : {"dofile", "loadfile", "require", "collectgarbage"}) {
        lua_pushnil(L);
        lua_setglobal(L, name);
    }
    static const luaL_Reg api[] = {{"print", print},
                                   {"readByte", readT<uint8_t>},
                                   {"readU16", readT<uint16_t>},
                                   {"readU32", readT<uint32_t>},
                                   {"readU64", readT<uint64_t>},
                                   {"readI32", readT<int32_t>},
                                   {"readBytes", readBytes},
                                   {"readString", readString},
                                   {"hex", hex},
                                   {"bytesToString", bytesToString},
                                   {"rol8", rol8},
                                   {"ror8", ror8},
                                   {"inv8", inv8},
                                   {nullptr, nullptr}};
    lua_pushglobaltable(L);
    luaL_setfuncs(L, api, 0);
    lua_pop(L, 1);
    lua_sethook(L, hook, LUA_MASKCOUNT, 10000);
    b.clock.start();

    const QByteArray source = code.toUtf8();
    QString result;
    // Une expression seule (« 1+1 ») rend sa valeur ; sinon le texte est un bloc d'instructions.
    int status = luaL_loadbuffer(L, ("return " + source).constData(), size_t(source.size()) + 7, "=script");
    if (status != LUA_OK) {
        lua_pop(L, 1);
        status = luaL_loadbuffer(L, source.constData(), size_t(source.size()), "=script");
    }
    if (status == LUA_OK) status = lua_pcall(L, 0, LUA_MULTRET, 0);
    if (status == LUA_OK) {
        const int n = lua_gettop(L);
        std::string values;
        for (int i = 1; i <= n; ++i) {
            if (i > 1) values += '\t';
            values += text(L, i);
        }
        if (n) append(b, values + '\n');
        result = QString::fromStdString(b.out).trimmed();
        if (result.isEmpty()) result = QStringLiteral("(no output: call print() or end with return)");
    } else {
        const char* message = lua_tostring(L, -1);
        result = QStringLiteral("error: %1").arg(QString::fromUtf8(message ? message : "out of memory"));
        if (!b.out.empty()) result += QStringLiteral("\noutput before the error:\n") + QString::fromStdString(b.out).trimmed();
    }
    lua_close(L);
    return result;
}
