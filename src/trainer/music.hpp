// Musique du trainer : module tracker (.xm / .mod / .s3m) rendu par libxm.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

class Music {
public:
    static constexpr int kRate = 44100;
    static constexpr size_t kScope = 512;

    Music();
    ~Music();
    Music(const Music&) = delete;
    Music& operator=(const Music&) = delete;

    bool load(const std::vector<uint8_t>& data);
    bool loaded() const { return ctx_ != nullptr; }
    const std::string& title() const { return title_; }

    void setEnabled(bool on) { enabled_ = on; }
    bool enabled() const { return enabled_; }

    // Fil audio : remplit `frames` trames stéréo 16 bits entrelacées.
    void render(int16_t* out, size_t frames);
    // Interface : dernières valeurs mono (-1..1) pour l'oscilloscope.
    void scope(float* out, size_t n);

private:
    void* ctx_ = nullptr;
    std::string title_;
    std::atomic<bool> enabled_{true};
    float gain_ = 0.f; // fondu à l'activation / à la coupure
    std::mutex scopeMutex_;
    float scope_[kScope] = {};
    size_t scopePos_ = 0;
};

// Sortie audio de la plateforme ; un fil dédié appelle Music::render().
class AudioOut {
public:
    AudioOut();
    ~AudioOut();
    bool start(Music* music);
    void stop();

private:
    struct Impl;
    Impl* d_ = nullptr;
};
