#include "music.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstring>

#ifdef CM_HAVE_XM
#define restrict __restrict
#include "xm.h"
#undef restrict
#endif

Music::Music() = default;

Music::~Music() { std::free(ctx_); }

#ifdef CM_HAVE_XM

bool Music::load(const std::vector<uint8_t>& data)
{
    if (ctx_ || data.empty()) return false;
    std::vector<char> pre(XM_PRESCAN_DATA_SIZE);
    auto* p = reinterpret_cast<xm_prescan_data_t*>(pre.data());
    const char* mod = reinterpret_cast<const char*>(data.data());
    const auto len = static_cast<uint32_t>(data.size());
    if (!xm_prescan_module(mod, len, p)) return false;
    char* pool = static_cast<char*>(std::malloc(xm_size_for_context(p)));
    if (!pool) return false;
    xm_context_t* ctx = xm_create_context(pool, p, mod, len);
    xm_set_sample_rate(ctx, kRate);
    if (const char* name = xm_get_module_name(ctx)) {
        title_ = name;
        // Les noms de modules sont en CP437 / ASCII : on ne garde que l'ASCII imprimable.
        for (char& ch : title_)
            if (static_cast<unsigned char>(ch) < 32 || static_cast<unsigned char>(ch) > 126) ch = ' ';
        while (!title_.empty() && title_.back() == ' ') title_.pop_back();
        title_.erase(0, title_.find_first_not_of(' ') == std::string::npos ? 0 : title_.find_first_not_of(' '));
    }
    ctx_ = ctx;
    return true;
}

void Music::render(int16_t* out, size_t frames)
{
    const bool on = enabled_ && ctx_;
    if (!on && gain_ <= 0.f) {
        std::memset(out, 0, frames * 2 * sizeof(int16_t));
    } else {
        float buf[512 * 2];
        size_t done = 0;
        const float step = 1.f / (0.15f * kRate); // fondu de 150 ms
        while (done < frames) {
            size_t n = std::min<size_t>(frames - done, 512);
            xm_generate_samples(static_cast<xm_context_t*>(ctx_), buf, static_cast<uint16_t>(n));
            for (size_t i = 0; i < n; ++i) {
                gain_ = std::clamp(gain_ + (on ? step : -step), 0.f, 1.f);
                for (int c = 0; c < 2; ++c) {
                    float v = buf[i * 2 + c] * gain_ * 1.0f;
                    out[(done + i) * 2 + c] = static_cast<int16_t>(std::lround(std::clamp(v, -1.f, 1.f) * 32767.f));
                }
            }
            done += n;
        }
    }
    std::lock_guard lock(scopeMutex_);
    for (size_t i = 0; i < frames; ++i) {
        scope_[scopePos_] = (out[i * 2] + out[i * 2 + 1]) / 65536.f;
        scopePos_ = (scopePos_ + 1) % kScope;
    }
}

#else

bool Music::load(const std::vector<uint8_t>&) { return false; }

void Music::render(int16_t* out, size_t frames) { std::memset(out, 0, frames * 2 * sizeof(int16_t)); }

#endif

void Music::scope(float* out, size_t n)
{
    std::lock_guard lock(scopeMutex_);
    n = std::min(n, kScope);
    for (size_t i = 0; i < n; ++i) out[i] = scope_[(scopePos_ + kScope - n + i) % kScope];
}
