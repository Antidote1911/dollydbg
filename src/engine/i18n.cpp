#include "i18n.hpp"

#include <atomic>
#include <cstdlib>
#include <string>
#include <unordered_map>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

namespace cm {

namespace {

struct Entry {
    const char* fr;
    const char* en;
};
const Entry kTable[] = {
#include "i18n_en.inc"
};

std::atomic<Lang> g_lang{Lang::French};

const std::unordered_map<std::string_view, const char*>& table()
{
    static const std::unordered_map<std::string_view, const char*> map = [] {
        std::unordered_map<std::string_view, const char*> m;
        m.reserve(sizeof(kTable) / sizeof(kTable[0]));
        for (const Entry& e : kTable) m.emplace(e.fr, e.en);
        return m;
    }();
    return map;
}

} // namespace

void setLanguage(Lang lang) { g_lang = lang; }
Lang language() { return g_lang; }

Lang systemLanguage()
{
#ifdef _WIN32
    return (GetUserDefaultUILanguage() & 0x3FF) == 0x0C /* LANG_FRENCH */ ? Lang::French : Lang::English;
#else
    // Même ordre de priorité que gettext.
    for (const char* var : {"LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"}) {
        const char* v = std::getenv(var);
        if (v && *v) return (v[0] == 'f' && v[1] == 'r') ? Lang::French : Lang::English;
    }
    return Lang::English;
#endif
}

const char* englishFor(std::string_view french)
{
    auto it = table().find(french);
    return it == table().end() ? nullptr : it->second;
}

const char* T(const char* french)
{
    if (g_lang.load() != Lang::English) return french;
    const char* en = englishFor(french);
    return en ? en : french;
}

} // namespace cm
