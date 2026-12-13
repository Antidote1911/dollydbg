// Logique du loader autonome : même fenêtre que le trainer ; lance le programme et écrit les patchs dans sa
// mémoire, sans modifier le fichier.
#pragma once

#include "engine.hpp"
#include "filechooser.hpp"
#include "patcher.hpp"
#include "process.hpp"

#include <chrono>
#include <string>
#include <vector>

class LoaderEngine : public Engine {
public:
    // 'target' : programme donné en argument (ou glissé sur le loader) ; vide = cherché par son nom dans le
    // dossier du loader, puis dans le dossier courant.
    LoaderEngine(cm::LoaderConfig c, const std::string& target, const std::string& selfPath);
    ~LoaderEngine() override;

    void start(bool) override; // lance le programme s'il est trouvé
    void tick() override;
    void shutdown() override;
    Labels labels() const override;

    // Lance le programme ; le résultat est dans message().
    bool launch();
    bool running() const { return pid_ > 0; }
    // Tous les patchs écrits ; 'failed' : abandon (programme fermé, version différente, écriture refusée).
    bool done() const { return applied_ == cfg_.patches.size(); }
    bool failed() const { return failed_; }

private:
    using Clock = std::chrono::steady_clock;
    cm::LoaderConfig cfg_;
    std::string target_, self_;
    std::string mainName_; // nom actuel du module principal dans les patchs
    FileChooser chooser_;
    cm::Process proc_;
    std::vector<cm::LoaderPatchState> state_;
    size_t applied_ = 0;
    bool failed_ = false;
    long pid_ = 0;
#ifdef _WIN32
    void* process_ = nullptr; // HANDLE du programme lancé
#else
    bool viaWine_ = false;    // programme Windows : wine le lance dans un autre processus, retrouvé par son nom
    bool launcherGone_ = false;
#endif
    Clock::time_point launched_{};

    void perform(size_t i) override;
    void setTarget(const std::string& path);
    void update();      // écrit ce qui peut l'être, met à jour le message
    bool spawn();       // crée le processus ; le programme est encore arrêté au retour (pid_ ouvert dans proc_)
    void resumeChild(); // laisse le programme démarrer
    bool childExited();
    bool programGone(); // programme fermé (sous wine : le processus du programme, pas celui de wine)
};

// Sans fenêtre : lance le programme, attend que les patchs soient écrits. Renvoie le code de sortie.
int runLoaderConsole(LoaderEngine& engine);
