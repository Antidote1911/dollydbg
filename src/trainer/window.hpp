// Fenêtre minimale à tampon d'image logiciel (pixels 0x00RRGGBB), sans aucune bibliothèque :
// Win32/GDI sous Windows, protocole X11 parlé directement sur le socket sous Linux.
#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

struct WinEvent {
    enum Type { Close, MouseDown, MouseMove, MouseLeave, Wheel, Key } type;
    int x = 0, y = 0;
    int value = 0; // Wheel : +1 haut / -1 bas ; Key : code evdev (Linux)
    int mods = 0;  // Key : modificateurs enfoncés (bits cm::kHotkey*)
};

class Window {
public:
    Window();
    ~Window();
    Window(const Window&) = delete;
    Window& operator=(const Window&) = delete;

    // Fenêtre sans bordure, de taille fixe. icon48 : 48x48 pixels 0xAARRGGBB (facultatif, X11 ;
    // sous Windows l'icône vient des ressources de l'exécutable).
    bool open(int width, int height, const std::string& title, const uint32_t* icon48 = nullptr);
    // Zone servant de barre de titre : un clic gauche y déplace la fenêtre.
    void setDragArea(int x0, int y0, int x1, int y1);
    void minimize();
    void close();
    // false si la connexion au serveur d'affichage est perdue.
    bool poll(std::vector<WinEvent>& events);
    void present(const uint32_t* pixels);
    // Windows : appelé pendant les boucles modales (déplacement de la fenêtre).
    void setIdleCallback(std::function<void()> cb);

private:
    struct Impl;
    Impl* d_ = nullptr;
};
