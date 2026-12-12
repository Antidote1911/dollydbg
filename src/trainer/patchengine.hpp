// Logique du patcher autonome : même fenêtre que le trainer, trois actions sur un fichier du disque.
#pragma once

#include "engine.hpp"
#include "patcher.hpp"

#include <string>

class PatchEngine : public Engine {
public:
    // 'target' : fichier donné en argument (ou glissé sur le .exe) ; vide = cherché par son nom dans le
    // dossier du patcher, puis dans le dossier courant.
    PatchEngine(cm::PatcherConfig c, const std::string& target, const std::string& selfPath);
    ~PatchEngine() override;

    void start(bool) override {} // aucun raccourci clavier
    void tick() override;
    void shutdown() override;
    Labels labels() const override;

    // Applique ou rétablit ; le résultat est dans message().
    bool run(bool restore);
    const std::string& target() const { return target_; }
    cm::PatchState state() const { return state_; }
    std::string stateText() const;

private:
    cm::PatcherConfig patch_;
    std::string target_, self_;
    cm::PatchState state_ = cm::PatchState::Missing;
    int dialogFd_ = -1; // Linux : sortie du sélecteur de fichiers du bureau
    int dialogPid_ = -1;
    std::string dialogOut_;

    void perform(size_t i) override;
    void choose();
    void setTarget(const std::string& path);
};

#ifndef _WIN32
// Sans fenêtre : demande confirmation dans le terminal. Renvoie le code de sortie.
int runPatchConsole(PatchEngine& engine);
#endif
