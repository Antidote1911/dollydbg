// Interface graphique du trainer, dans l'esprit des keygens : rendu logiciel, starfield,
// scroller sinusoïdal, oscilloscope de la musique.
#pragma once

#include "engine.hpp"

#include <atomic>

struct GuiOptions {
    bool mute = false;
    // Si non vide : enregistre une capture (PNG, ou PPM si .ppm) après ~1,5 s puis quitte (tests).
    std::string screenshot;
};

// Renvoie false si aucune fenêtre n'a pu être ouverte (l'appelant bascule alors en console).
bool runGui(Engine& engine, std::atomic<bool>& quit, const GuiOptions& opt);
