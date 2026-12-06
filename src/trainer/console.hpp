// Interface console du trainer (Linux : repli sans serveur d'affichage, ou --console).
#pragma once
#ifndef _WIN32

#include "engine.hpp"

#include <atomic>

void runConsole(Engine& engine, std::atomic<bool>& quit);

#endif
