#include "i18n.hpp"
#include "engine.hpp"

#include "expression.hpp"
#include "types.hpp"

#include <cstring>

using namespace cm;

Engine::Engine(TrainerConfig c) : cfg_(std::move(c)), states_(cfg_.cheats.size()) {}

void Engine::start(bool terminalKeys)
{
    std::vector<HotKey> keys;
    for (auto& c : cfg_.cheats)
        if (c.key != HotKey::None) keys.push_back(c.key);
    hk_.init(keys, terminalKeys);
}

Engine::Labels Engine::labels() const
{
    Labels l;
    l.subtitle = "· trainer +" + std::to_string(cfg_.cheats.size()) + " ·";
    l.target = T("Jeu : ");
    l.targetName = cfg_.processName;
    l.ready = connected();
    l.status = l.ready ? T("connecté · PID ") + std::to_string(pid()) : T("en attente du jeu…");
    l.hint = T("Cliquez sur un cheat ou utilisez son raccourci en jeu");
    l.credit = T("Trainer généré avec DollyDbg");
#ifdef _WIN32
    l.footer = T("Raccourcis globaux actifs");
#else
    l.footer = globalHotkeys() ? T("Raccourcis globaux actifs") : T("Raccourcis : fenêtre active (sudo = globaux)");
#endif
    return l;
}

bool Engine::isToggle(size_t i) const
{
    auto a = cfg_.cheats[i].action;
    return a == TrainerAction::ToggleFreeze || a == TrainerAction::ToggleScript;
}

void Engine::say(std::string m)
{
    // Une seule ligne : certaines erreurs du cœur sont des paragraphes entiers.
    if (auto nl = m.find('\n'); nl != std::string::npos) m.resize(nl);
    message_ = std::move(m);
    ++revision_;
}

void Engine::tick()
{
    auto now = Clock::now();
    if (!proc_.isOpen() || !proc_.isAlive()) {
        if (proc_.isOpen()) {
            proc_.close();
            for (auto& s : states_) s = CheatState{};
            say(T("Le jeu s'est fermé."));
        }
        if (now - lastSearch_ > std::chrono::seconds(1)) {
            lastSearch_ = now;
            if (auto pid = Process::findByName(cfg_.processName)) {
                if (proc_.open(*pid))
                    say(T("Jeu détecté (PID ") + std::to_string(*pid) + ").");
                else {
                    std::string err = proc_.lastError();
#ifndef _WIN32
                    if (err.rfind(T("Accès refusé"), 0) == 0) err = T("Accès refusé à la mémoire du jeu : relancez le trainer avec sudo.");
#endif
                    if (message_ != err) say(err);
                }
            }
        }
    }
    for (auto k : hk_.poll()) windowKey(k);
    if (proc_.isOpen() && now - lastFreeze_ > std::chrono::milliseconds(50)) {
        lastFreeze_ = now;
        applyFreezes();
    }
}

void Engine::windowKey(HotKey k)
{
    if (k == HotKey::None) return;
    for (size_t i = 0; i < cfg_.cheats.size(); ++i)
        if (cfg_.cheats[i].key == k) trigger(i);
}

void Engine::shutdown()
{
    if (!proc_.isOpen()) return;
    for (size_t i = 0; i < cfg_.cheats.size(); ++i)
        if (states_[i].script.enabled) {
            std::string err;
            PatchScript::run(proc_, cfg_.cheats[i].script, false, states_[i].script, &err);
        }
}

void Engine::trigger(size_t i)
{
    if (i >= cfg_.cheats.size()) return;
    lastTriggered_ = static_cast<int>(i);
    ++triggerCount_;
    ++revision_;
    perform(i);
}

void Engine::perform(size_t i)
{
    if (!proc_.isOpen()) {
        say(T("Jeu non détecté : lancez « ") + cfg_.processName + T(" »."));
        return;
    }
    apply(i);
}

void Engine::apply(size_t i)
{
    auto& c = cfg_.cheats[i];
    auto& st = states_[i];
    std::string err;
    switch (c.action) {
    case TrainerAction::ToggleScript:
        if (PatchScript::run(proc_, c.script, !st.script.enabled, st.script, &err)) {
            st.active = st.script.enabled;
            say(c.name + (st.active ? T(" : activé") : T(" : désactivé")));
        } else {
            say(c.name + T(" : ") + err);
        }
        return;
    case TrainerAction::ToggleFreeze:
        if (st.active) {
            st.active = false;
            say(c.name + T(" : désactivé"));
            return;
        }
        [[fallthrough]];
    case TrainerAction::SetValue: {
        auto bytes = encodeValue(c.type, c.value, c.hex);
        auto addr = evaluateAddress(&proc_, c.address, &err);
        if (!bytes || !addr) {
            say(c.name + T(" : ") + (addr ? T("valeur invalide") : err));
            return;
        }
        proc_.write(*addr, *bytes);
        st.bytes = *bytes;
        if (c.action == TrainerAction::ToggleFreeze) {
            st.active = true;
            say(c.name + T(" : activé"));
        } else {
            say(c.name + T(" : valeur définie à ") + c.value);
        }
        return;
    }
    case TrainerAction::AddValue: {
        auto addr = evaluateAddress(&proc_, c.address, &err);
        size_t sz = fixedSize(c.type);
        if (!addr || !sz) {
            say(c.name + T(" : ") + (addr ? T("type non numérique") : err));
            return;
        }
        std::vector<uint8_t> cur(sz);
        if (!proc_.readExact(*addr, cur.data(), sz)) {
            say(c.name + T(" : lecture impossible"));
            return;
        }
        std::vector<uint8_t> out(sz);
        if (isFloating(c.type)) {
            double add = parseDouble(c.value).value_or(0);
            if (c.type == ValueType::Float) {
                float f;
                std::memcpy(&f, cur.data(), 4);
                f += static_cast<float>(add);
                std::memcpy(out.data(), &f, 4);
            } else {
                double d;
                std::memcpy(&d, cur.data(), 8);
                d += add;
                std::memcpy(out.data(), &d, 8);
            }
        } else {
            int64_t v = 0;
            std::memcpy(&v, cur.data(), sz);
            v += parseInt(c.value, c.hex).value_or(0); // modulo 2^n : le signe ne change pas les octets écrits
            std::memcpy(out.data(), &v, sz);
        }
        proc_.write(*addr, out);
        say(c.name + T(" : ") + formatValue(c.type, out.data(), sz, false, c.sign));
        return;
    }
    }
}

void Engine::applyFreezes()
{
    for (size_t i = 0; i < cfg_.cheats.size(); ++i) {
        auto& c = cfg_.cheats[i];
        auto& st = states_[i];
        if (c.action != TrainerAction::ToggleFreeze || !st.active || st.bytes.empty()) continue;
        if (auto a = evaluateAddress(&proc_, c.address, nullptr)) proc_.write(*a, st.bytes);
    }
}
