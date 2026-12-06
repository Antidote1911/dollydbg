#ifndef _WIN32
#include "i18n.hpp"
#include "console.hpp"

#include <chrono>
#include <cstdio>
#include <thread>

using namespace cm;

namespace {

const char* kReset = "\x1b[0m";
const char* kBold = "\x1b[1m";
const char* kGreen = "\x1b[32;1m";
const char* kRed = "\x1b[31m";
const char* kCyan = "\x1b[36;1m";
const char* kYellow = "\x1b[33;1m";
const char* kDim = "\x1b[2m";

void draw(const Engine& eng)
{
    const auto& cfg = eng.config();
    std::string o;
    o += "\x1b[2J\x1b[H";
    o += std::string(kCyan) + "  ★ " + cfg.title + " ★" + kReset + "\n";
    o += std::string(kDim) + T("  Trainer généré avec Dollydebug") + kReset + "\n\n";
    if (!cfg.about.empty()) o += "  " + cfg.about + "\n\n";
    o += T("  Jeu : ") + std::string(kBold) + cfg.processName + kReset + "  ";
    if (eng.connected())
        o += std::string(kGreen) + T("[connecté, PID ") + std::to_string(eng.pid()) + "]" + kReset;
    else
        o += std::string(kYellow) + T("[en attente du jeu…]") + kReset;
    o += "\n\n";
    o += std::string(kBold) + T("  Touche        Cheat                                   État") + kReset + "\n";
    o += "  ──────────────────────────────────────────────────────────────\n";
    auto pad = [](std::string s, size_t w) {
        // largeur approximative en tenant compte de l'UTF-8
        size_t vis = 0;
        for (unsigned char ch : s)
            if ((ch & 0xC0) != 0x80) ++vis;
        if (vis < w) s.append(w - vis, ' ');
        return s;
    };
    for (size_t i = 0; i < cfg.cheats.size(); ++i) {
        auto& c = cfg.cheats[i];
        o += "  " + pad(hotkeyName(c.key), 14) + pad(c.name, 40);
        if (eng.isToggle(i))
            o += eng.active(i) ? std::string(kGreen) + "[ ON ]" + kReset : std::string(kRed) + "[OFF ]" + kReset;
        else
            o += std::string(kDim) + "(action)" + kReset;
        o += "\n";
    }
    o += "\n  " + std::string(kYellow) + eng.message() + kReset + "\n\n";
    o += std::string(kDim);
    if (eng.globalHotkeys())
        o += T("  Raccourcis globaux actifs (fonctionnent en jeu). Ctrl+C pour quitter.\n");
    else
        o += T("  Raccourcis actifs quand ce terminal a le focus (lancez avec sudo pour des\n"
             "  raccourcis globaux). Ctrl+C pour quitter.\n");
    o += kReset;
    std::fwrite(o.data(), 1, o.size(), stdout);
    std::fflush(stdout);
}

} // namespace

void runConsole(Engine& eng, std::atomic<bool>& quit)
{
    using Clock = std::chrono::steady_clock;
    std::printf("\x1b]0;%s\x07", eng.config().title.c_str());
    eng.start(true);
    unsigned seen = 0;
    auto lastDraw = Clock::time_point{};
    while (!quit) {
        eng.tick();
        auto now = Clock::now();
        if (eng.revision() != seen || now - lastDraw > std::chrono::seconds(2)) {
            seen = eng.revision();
            lastDraw = now;
            draw(eng);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    std::printf("%s\n%s", kReset, T("Trainer fermé.\n"));
}
#endif
