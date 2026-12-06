// CheatMagic - stub de trainer autonome.
// Ce programme lit la configuration ajoutée à la fin de son propre exécutable, attend le jeu,
// puis applique les cheats (raccourcis clavier globaux ou clic dans la fenêtre).
//
// Interface : fenêtre « keygen » à rendu logiciel (Win32/GDI ou X11 brut), avec musique tracker.
// Sous Linux, repli automatique sur la console sans serveur d'affichage.
//   --console     force l'interface console (Linux)
//   --mute        démarre sans musique

#include "i18n.hpp"
#include "console.hpp"
#include "engine.hpp"
#include "gui.hpp"
#include "trainer.hpp"

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <string>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

using namespace cm;

namespace {

std::atomic<bool> g_quit{false};

// Fonction et non constante : la langue est choisie au démarrage de main().
const char* stubText()
{
    return T("Ceci est le modèle (stub) de trainer de Dollydebug.\n"
                              "Il ne contient aucun cheat : générez un trainer depuis Dollydebug\n"
                              "(menu Triche > Générer un trainer autonome…).");
}

#ifdef _WIN32
std::wstring widen(const std::string& s)
{
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    std::wstring w(static_cast<size_t>(n > 0 ? n : 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}
std::string selfPath()
{
    std::wstring buf(32768, L'\0');
    DWORD n = GetModuleFileNameW(nullptr, buf.data(), 32768);
    int len = WideCharToMultiByte(CP_UTF8, 0, buf.data(), static_cast<int>(n), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, buf.data(), static_cast<int>(n), s.data(), len, nullptr, nullptr);
    return s;
}
void fatal(const char* text) { MessageBoxW(nullptr, widen(text).c_str(), L"Dollydebug", MB_OK | MB_ICONINFORMATION); }
#else
void sigHandler(int) { g_quit = true; }
std::string selfPath() { return "/proc/self/exe"; }
void fatal(const char* text) { std::printf("%s\n", text); }
#endif

} // namespace

int main(int argc, char** argv)
{
    setLanguage(systemLanguage()); // français si la locale est française, anglais sinon
    bool console = false;
    GuiOptions opt;
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--console")) console = true;
        else if (!std::strcmp(argv[i], "--mute")) opt.mute = true;
        else if (!std::strcmp(argv[i], "--screenshot") && i + 1 < argc) opt.screenshot = argv[++i];
    }
#ifndef _WIN32
    std::signal(SIGINT, sigHandler);
    std::signal(SIGTERM, sigHandler);
#endif
    auto cfg = loadEmbeddedTrainer(selfPath());
    if (!cfg) {
        fatal(stubText());
        return 1;
    }
#ifndef _WIN32
    if (::geteuid() != 0)
        std::fputs(T("Astuce : lancez ce trainer avec sudo pour accéder à la mémoire du jeu\n"
                   "et activer les raccourcis globaux.\n"),
                   stderr);
#endif
    Engine engine(std::move(*cfg));
    bool shown = !console && runGui(engine, g_quit, opt);
#ifdef _WIN32
    if (!shown) {
        fatal(T("Impossible d'ouvrir la fenêtre du trainer."));
        return 1;
    }
#else
    if (!shown) runConsole(engine, g_quit);
#endif
    engine.shutdown();
    return 0;
}
