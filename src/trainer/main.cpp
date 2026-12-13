// DollyDbg - stub de trainer et de patcher autonomes.
// Ce programme lit la configuration ajoutée à la fin de son propre exécutable, attend le jeu,
// puis applique les cheats (raccourcis clavier globaux ou clic dans la fenêtre).
//
// Interface : fenêtre « keygen » à rendu logiciel (Win32/GDI ou X11 brut), avec musique tracker.
// Sous Linux, repli automatique sur la console sans serveur d'affichage.
//   --console     force l'interface console (Linux)
//   --mute        démarre sans musique
// Avec les données d'un patcher, le même programme modifie un fichier (voir patchengine.hpp) :
//   [fichier]            fichier à modifier (sinon cherché à côté du patcher)
//   --apply, --restore   sans fenêtre ; code de sortie 0 si le fichier a été modifié
// Avec les données d'un loader, il lance le programme et le patche en mémoire (voir loaderengine.hpp) :
//   [programme]          programme à lancer (sinon cherché à côté du loader)
//   --apply              sans fenêtre ; code de sortie 0 une fois le programme patché

#include "i18n.hpp"
#include "console.hpp"
#include "engine.hpp"
#include "gui.hpp"
#include "loaderengine.hpp"
#include "patchengine.hpp"
#include "payload.hpp"
#include "trainer.hpp"

#include <atomic>
#include <csignal>
#include <cstdio>
#include <filesystem>
#include <string>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <shellapi.h>
#else
#include <unistd.h>
#endif

using namespace cm;

namespace {

std::atomic<bool> g_quit{false};

// Fonction et non constante : la langue est choisie au démarrage de main().
const char* stubText()
{
    return T("Ceci est le modèle (stub) de trainer de DollyDbg.\n"
                              "Il ne contient aucun cheat : générez un trainer depuis DollyDbg\n"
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
// argv est dans la page de codes ANSI : les chemins accentués viennent de la ligne de commande large.
std::vector<std::string> arguments(int, char**)
{
    std::vector<std::string> out;
    int n = 0;
    if (wchar_t** w = CommandLineToArgvW(GetCommandLineW(), &n)) {
        for (int i = 1; i < n; ++i) out.push_back(pathToUtf8(std::filesystem::path(w[i])));
        LocalFree(w);
    }
    return out;
}
void fatal(const char* text) { MessageBoxW(nullptr, widen(text).c_str(), L"DollyDbg", MB_OK | MB_ICONINFORMATION); }
#else
void sigHandler(int) { g_quit = true; }
std::string selfPath()
{
    std::error_code ec;
    const auto p = std::filesystem::read_symlink("/proc/self/exe", ec);
    return ec ? std::string("/proc/self/exe") : p.string();
}
std::vector<std::string> arguments(int argc, char** argv) { return {argv + 1, argv + argc}; }
void fatal(const char* text) { std::printf("%s\n", text); }
#endif

} // namespace

int main(int argc, char** argv)
{
    setLanguage(systemLanguage()); // français si la locale est française, anglais sinon
    bool console = false, apply = false, restore = false;
    std::string target;
    GuiOptions opt;
    const std::vector<std::string> args = arguments(argc, argv);
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--console") console = true;
        else if (args[i] == "--mute") opt.mute = true;
        else if (args[i] == "--apply") apply = true;
        else if (args[i] == "--restore") restore = true;
        else if (args[i] == "--screenshot" && i + 1 < args.size()) opt.screenshot = args[++i];
        else if (args[i].rfind("--", 0) != 0) target = args[i];
    }
#ifndef _WIN32
    std::signal(SIGINT, sigHandler);
    std::signal(SIGTERM, sigHandler);
#endif
    if (auto patch = loadEmbeddedPatcher(selfPath())) {
        PatchEngine engine(std::move(*patch), target, selfPath());
        if (apply || restore) {
            const bool ok = engine.run(restore && !apply);
            std::printf("%s\n", engine.message().c_str());
            return ok ? 0 : 1;
        }
        if (!console && runGui(engine, g_quit, opt)) return 0;
#ifdef _WIN32
        fatal(T("Impossible d'ouvrir la fenêtre du patcher."));
        return 1;
#else
        return runPatchConsole(engine);
#endif
    }
    if (auto loader = loadEmbeddedLoader(selfPath())) {
        LoaderEngine engine(std::move(*loader), target, selfPath());
        if (apply) return runLoaderConsole(engine);
        if (!console && runGui(engine, g_quit, opt)) return 0;
#ifdef _WIN32
        fatal(T("Impossible d'ouvrir la fenêtre du loader."));
        return 1;
#else
        return runLoaderConsole(engine);
#endif
    }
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
