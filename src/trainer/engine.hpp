// Logique du trainer, indépendante de l'interface (console ou fenêtre).
#pragma once

#include "hotkeys.hpp"
#include "process.hpp"
#include "script.hpp"
#include "trainer.hpp"

#include <chrono>
#include <string>
#include <vector>

class Engine {
public:
    explicit Engine(cm::TrainerConfig c);
    virtual ~Engine() = default;

    // Textes de la fenêtre qui changent entre un trainer et un patcher.
    struct Labels {
        std::string subtitle;           // sous le titre
        std::string target, targetName; // « Jeu : », nom du jeu ou du fichier
        std::string status;             // à droite, en vert si 'ready'
        bool ready = false;
        std::string hint, credit; // texte défilant
        std::string footer;       // barre du bas
        bool keys = true;         // colonne des raccourcis
    };
    virtual Labels labels() const;

    virtual void start(bool terminalKeys);
    // À appeler régulièrement : recherche du jeu, raccourcis, gels.
    virtual void tick();
    void trigger(size_t i);
    // Touche reçue par la fenêtre (utile sans raccourcis globaux).
    void windowKey(cm::HotKey k);
    // Désactive proprement les scripts actifs.
    virtual void shutdown();

    const cm::TrainerConfig& config() const { return cfg_; }
    bool connected() const { return proc_.isOpen(); }
    uint32_t pid() const { return proc_.pid(); }
    bool active(size_t i) const { return states_[i].active; }
    bool isToggle(size_t i) const;
    const std::string& message() const { return message_; }
    bool globalHotkeys() const { return hk_.global(); }
    // Incrémenté à chaque changement d'état visible ; lastTriggered() = dernier cheat déclenché.
    unsigned revision() const { return revision_; }
    int lastTriggered() const { return lastTriggered_; }
    unsigned triggerCount() const { return triggerCount_; }

protected:
    void say(std::string m);

private:
    using Clock = std::chrono::steady_clock;
    struct CheatState {
        bool active = false;
        std::vector<uint8_t> bytes;
        cm::ScriptState script;
    };

    cm::TrainerConfig cfg_;
    std::vector<CheatState> states_;
    cm::Process proc_;
    HotkeyReader hk_;
    std::string message_;
    unsigned revision_ = 1;
    int lastTriggered_ = -1;
    unsigned triggerCount_ = 0;
    Clock::time_point lastSearch_{};
    Clock::time_point lastFreeze_{};

    virtual void perform(size_t i); // action de la ligne i
    void apply(size_t i);
    void applyFreezes();
};
