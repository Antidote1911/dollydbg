// Sortie audio Windows : waveOut (winmm, présent sur tous les Windows).
#ifdef _WIN32
#include "music.hpp"

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <mmsystem.h>

#include <thread>

namespace {
constexpr int kBuffers = 4;
constexpr int kFrames = 2048;
} // namespace

struct AudioOut::Impl {
    Music* music = nullptr;
    HWAVEOUT dev = nullptr;
    HANDLE event = nullptr;
    WAVEHDR hdr[kBuffers] = {};
    int16_t data[kBuffers][kFrames * 2] = {};
    std::atomic<bool> quit{false};
    std::thread thread;

    void run()
    {
        while (!quit) {
            for (auto& h : hdr) {
                if (quit) break;
                if (h.dwFlags & WHDR_INQUEUE) continue;
                music->render(reinterpret_cast<int16_t*>(h.lpData), kFrames);
                waveOutWrite(dev, &h, sizeof(WAVEHDR));
            }
            WaitForSingleObject(event, 100);
        }
    }
};

AudioOut::AudioOut() = default;
AudioOut::~AudioOut() { stop(); }

bool AudioOut::start(Music* music)
{
    if (d_ || !music) return false;
    auto* d = new Impl;
    d->music = music;
    d->event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    WAVEFORMATEX fmt = {};
    fmt.wFormatTag = WAVE_FORMAT_PCM;
    fmt.nChannels = 2;
    fmt.nSamplesPerSec = Music::kRate;
    fmt.wBitsPerSample = 16;
    fmt.nBlockAlign = 4;
    fmt.nAvgBytesPerSec = Music::kRate * 4;
    if (!d->event || waveOutOpen(&d->dev, WAVE_MAPPER, &fmt, reinterpret_cast<DWORD_PTR>(d->event), 0,
                                 CALLBACK_EVENT) != MMSYSERR_NOERROR) {
        if (d->event) CloseHandle(d->event);
        delete d;
        return false;
    }
    for (int i = 0; i < kBuffers; ++i) {
        d->hdr[i].lpData = reinterpret_cast<LPSTR>(d->data[i]);
        d->hdr[i].dwBufferLength = sizeof(d->data[i]);
        waveOutPrepareHeader(d->dev, &d->hdr[i], sizeof(WAVEHDR));
    }
    d->thread = std::thread([d] { d->run(); });
    d_ = d;
    return true;
}

void AudioOut::stop()
{
    if (!d_) return;
    d_->quit = true;
    SetEvent(d_->event);
    d_->thread.join();
    waveOutReset(d_->dev);
    for (auto& h : d_->hdr) waveOutUnprepareHeader(d_->dev, &h, sizeof(WAVEHDR));
    waveOutClose(d_->dev);
    CloseHandle(d_->event);
    delete d_;
    d_ = nullptr;
}
#endif
