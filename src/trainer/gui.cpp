#include "i18n.hpp"
#include "gui.hpp"

#include "font8x16.hpp"
#include "music.hpp"
#include "png.hpp"
#include "window.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <thread>

using cm::HotKey;
using cm::T;

namespace {

constexpr int kW = 560;
constexpr int kRowH = 26;
constexpr int kMaxRows = 12;
constexpr int kBtn = 20; // boutons réduire / fermer

uint32_t mix(uint32_t a, uint32_t b, float t)
{
    t = std::clamp(t, 0.f, 1.f);
    auto ch = [&](int s) {
        float x = static_cast<float>((a >> s) & 0xFF), y = static_cast<float>((b >> s) & 0xFF);
        return static_cast<uint32_t>(x + (y - x) * t + 0.5f) << s;
    };
    return ch(16) | ch(8) | ch(0);
}

// Décode un caractère UTF-8 ; avance `i`.
uint32_t nextCodepoint(const std::string& s, size_t& i)
{
    unsigned char c = static_cast<unsigned char>(s[i++]);
    if (c < 0x80) return c;
    int extra = c >= 0xF0 ? 3 : c >= 0xE0 ? 2 : c >= 0xC0 ? 1 : 0;
    uint32_t cp = c & (0x3F >> extra);
    while (extra-- > 0 && i < s.size() && (static_cast<unsigned char>(s[i]) & 0xC0) == 0x80)
        cp = (cp << 6) | (static_cast<unsigned char>(s[i++]) & 0x3F);
    return cp;
}

const uint8_t* glyph(uint32_t cp)
{
    static const uint8_t* table[0x2700] = {};
    static bool init = false;
    if (!init) {
        for (auto& g : font8x16::kGlyphs) table[g.cp] = g.rows;
        init = true;
    }
    if (cp == 0x00A0 || cp == 0x202F) cp = ' '; // espaces insécables
    if (cp < 0x2700 && table[cp]) return table[cp];
    return table[static_cast<unsigned>('?')];
}

int textWidth(const std::string& s, int scale = 1)
{
    int n = 0;
    for (size_t i = 0; i < s.size();) {
        nextCodepoint(s, i);
        ++n;
    }
    return n * 8 * scale;
}

// Tronque avec « … » si le texte dépasse `maxW` pixels.
std::string elide(const std::string& s, int maxW)
{
    if (textWidth(s) <= maxW) return s;
    std::string out;
    int w = 8;
    for (size_t i = 0; i < s.size();) {
        size_t start = i;
        nextCodepoint(s, i);
        if (w + 8 > maxW) break;
        out.append(s, start, i - start);
        w += 8;
    }
    return out + "…";
}

struct Canvas {
    int w = 0, h = 0;
    std::vector<uint32_t> px;
    int cx0 = 0, cy0 = 0, cx1 = 0, cy1 = 0;

    void resize(int W, int H)
    {
        w = W;
        h = H;
        px.assign(static_cast<size_t>(W) * H, 0);
        noClip();
    }
    void clip(int x0, int y0, int x1, int y1)
    {
        cx0 = std::max(0, x0);
        cy0 = std::max(0, y0);
        cx1 = std::min(w, x1);
        cy1 = std::min(h, y1);
    }
    void noClip() { clip(0, 0, w, h); }
    void put(int x, int y, uint32_t c)
    {
        if (x >= cx0 && x < cx1 && y >= cy0 && y < cy1) px[static_cast<size_t>(y) * w + x] = c;
    }
    void blend(int x, int y, uint32_t c, float a)
    {
        if (x >= cx0 && x < cx1 && y >= cy0 && y < cy1) {
            uint32_t& d = px[static_cast<size_t>(y) * w + x];
            d = mix(d, c, a);
        }
    }
    void add(int x, int y, uint32_t c, float a)
    {
        if (x < cx0 || x >= cx1 || y < cy0 || y >= cy1) return;
        uint32_t& d = px[static_cast<size_t>(y) * w + x];
        auto ch = [&](int s) {
            int v = static_cast<int>((d >> s) & 0xFF) + static_cast<int>(static_cast<float>((c >> s) & 0xFF) * a);
            return static_cast<uint32_t>(std::min(v, 255)) << s;
        };
        d = ch(16) | ch(8) | ch(0);
    }
    void fill(int x, int y, int W, int H, uint32_t c, float a = 1.f)
    {
        for (int j = std::max(y, cy0); j < std::min(y + H, cy1); ++j)
            for (int i = std::max(x, cx0); i < std::min(x + W, cx1); ++i) {
                uint32_t& d = px[static_cast<size_t>(j) * w + i];
                d = a >= 1.f ? c : mix(d, c, a);
            }
    }
    // Rectangle aux coins coupés (2 px) : rempli et / ou contour.
    void box(int x, int y, int W, int H, uint32_t c, float fillA, float lineA)
    {
        for (int j = 0; j < H; ++j) {
            int inset = (j == 0 || j == H - 1) ? 2 : (j == 1 || j == H - 2) ? 1 : 0;
            for (int i = inset; i < W - inset; ++i) {
                bool edge = j == 0 || j == H - 1 || i == inset || i == W - inset - 1 ||
                            ((j == 1 || j == H - 2) && (i < 2 || i >= W - 2));
                float a = edge ? std::max(lineA, fillA) : fillA;
                if (a > 0.f) blend(x + i, y + j, c, a);
            }
        }
    }
    void disc(int cx, int cy, int r, uint32_t c, float a = 1.f)
    {
        for (int j = -r; j <= r; ++j)
            for (int i = -r; i <= r; ++i) {
                float dist = std::sqrt(static_cast<float>(i * i + j * j));
                float cov = std::clamp(static_cast<float>(r) + 0.5f - dist, 0.f, 1.f);
                if (cov > 0.f) blend(cx + i, cy + j, c, cov * a);
            }
    }
    // Texte ; c2 != c : dégradé vertical de c (haut) vers c2 (bas).
    void text(int x, int y, const std::string& s, uint32_t c, int scale = 1, uint32_t c2 = 0xFFFFFFFF)
    {
        for (size_t i = 0; i < s.size(); x += 8 * scale) {
            const uint8_t* g = glyph(nextCodepoint(s, i));
            if (x + 8 * scale <= cx0 || x >= cx1) continue;
            for (int gy = 0; gy < 16; ++gy) {
                uint8_t bits = g[gy];
                if (!bits) continue;
                uint32_t col = c2 == 0xFFFFFFFF ? c : mix(c, c2, static_cast<float>(gy) / 15.f);
                for (int gx = 0; gx < 8; ++gx)
                    if (bits & (0x80 >> gx))
                        for (int sy = 0; sy < scale; ++sy)
                            for (int sx = 0; sx < scale; ++sx) put(x + gx * scale + sx, y + gy * scale + sy, col);
            }
        }
    }
    void textCentered(int cx, int y, const std::string& s, uint32_t c, int scale = 1, uint32_t c2 = 0xFFFFFFFF)
    {
        text(cx - textWidth(s, scale) / 2, y, s, c, scale, c2);
    }
};

struct Star {
    float x, y, speed;
};

class Gui {
public:
    Gui(Engine& e, std::atomic<bool>& quit, const GuiOptions& opt) : eng_(e), quit_(quit), opt_(opt) {}

    bool run()
    {
        const auto& cfg = eng_.config();
        accent_ = cfg.accent & 0xFFFFFF;
        if (((accent_ >> 16) & 0xFF) + ((accent_ >> 8) & 0xFF) + (accent_ & 0xFF) < 150) accent_ = 0x35E0FF; // trop sombre
        rows_ = std::clamp(static_cast<int>(cfg.cheats.size()), 3, kMaxRows);
        // Case « touche » : élargie pour les raccourcis avec modificateurs (Ctrl+Maj+F1).
        keyW_ = 92;
        for (auto& c : cfg.cheats)
            if (c.key != HotKey::None) keyW_ = std::clamp(textWidth(cm::hotkeyName(c.key)) + 12, keyW_, 200);
        // En-tête : logo personnalisé s'il y en a un, sinon titre en grand.
        hasBanner_ = cfg.bannerW > 0 && cfg.bannerH > 0 && cfg.bannerW <= kW &&
                     cfg.banner.size() == static_cast<size_t>(cfg.bannerW) * cfg.bannerH * 4;
        sepY_ = hasBanner_ ? std::max(46, cfg.bannerH + 20) : 82;
        listTop_ = sepY_ + 42;
        listH_ = rows_ * kRowH;
        msgY_ = listTop_ + listH_ + 12;
        scrollY_ = msgY_ + 30;
        barY_ = scrollY_ + 60;
        cv_.resize(kW, barY_ + 26);

        const uint32_t* icon = nullptr;
        std::vector<uint32_t> iconPx;
        for (auto& ic : cfg.icons)
            if (ic.size == 48 && ic.bgra.size() == 48 * 48 * 4) {
                iconPx.resize(48 * 48);
                for (size_t i = 0; i < iconPx.size(); ++i)
                    iconPx[i] = static_cast<uint32_t>(ic.bgra[i * 4]) | (static_cast<uint32_t>(ic.bgra[i * 4 + 1]) << 8) |
                                (static_cast<uint32_t>(ic.bgra[i * 4 + 2]) << 16) | (static_cast<uint32_t>(ic.bgra[i * 4 + 3]) << 24);
                icon = iconPx.data();
            }
        if (!win_.open(cv_.w, cv_.h, cfg.title, icon)) return false;
        win_.setDragArea(0, 0, kW - 2 * kBtn - 10, sepY_); // l'en-tête sert de barre de titre
        eng_.start(false);
        win_.setIdleCallback([this] { step(); });

        if (music_.load(cfg.music)) {
            music_.setEnabled(!opt_.mute);
            audio_.start(&music_);
        }
        buildScrollText();
        uint32_t seed = 12345;
        auto rnd = [&] {
            seed = seed * 1664525u + 1013904223u;
            return static_cast<float>(seed >> 8) / 16777216.f;
        };
        for (auto& s : stars_) s = {rnd() * static_cast<float>(kW), rnd() * static_cast<float>(cv_.h), 8.f + rnd() * rnd() * 70.f};
        t0_ = Clock::now();
        flash_.assign(cfg.cheats.size(), -10.0);

        while (!quit_ && !closed_) {
            step();
            std::this_thread::sleep_for(std::chrono::milliseconds(8));
        }
        audio_.stop();
        win_.close();
        return true;
    }

private:
    using Clock = std::chrono::steady_clock;

    Engine& eng_;
    std::atomic<bool>& quit_;
    GuiOptions opt_;
    Window win_;
    Canvas cv_;
    Music music_;
    AudioOut audio_;
    uint32_t accent_ = 0x35E0FF;
    int rows_ = 3, listH_ = 0, msgY_ = 0, scrollY_ = 0, barY_ = 0;
    int sepY_ = 82, listTop_ = 124, keyW_ = 92;
    bool hasBanner_ = false;
    int first_ = 0;       // première ligne visible
    int mouseX_ = -1, mouseY_ = -1;
    bool closed_ = false;
    Star stars_[110] = {};
    std::string scrollText_;
    Clock::time_point t0_{};
    double lastFrame_ = -1, lastStars_ = 0, msgTime_ = -10;
    unsigned seenRev_ = 0, seenTrig_ = 0;
    std::vector<double> flash_;
    int frames_ = 0;

    double now() const { return std::chrono::duration<double>(Clock::now() - t0_).count(); }

    void buildScrollText()
    {
        const auto& cfg = eng_.config();
        const Engine::Labels labels = eng_.labels();
        std::string s;
        auto add = [&](const std::string& part) {
            if (part.empty()) return;
            if (!s.empty()) s += "   •••   ";
            for (char ch : part) s += (ch == '\n' || ch == '\r' || ch == '\t') ? ' ' : ch;
        };
        add(cfg.title);
        add(cfg.about);
        if (music_.loaded()) add(T("Musique : ") + (music_.title().empty() ? std::string(T("module sans titre")) : music_.title()));
        add(labels.hint);
        add(labels.credit);
        scrollText_ = s + "   •••   ";
    }

    // Zone cliquable du bouton musique.
    bool overMusic(int x, int y) const { return music_.loaded() && x >= kW - 78 && x < kW - 8 && y >= barY_ + 3 && y < barY_ + 23; }
    // Boutons de la barre de titre : 1 = réduire, 2 = fermer, 0 = aucun.
    int overButton(int x, int y) const
    {
        if (y < 6 || y >= 6 + kBtn) return 0;
        if (x >= kW - 6 - kBtn && x < kW - 6) return 2;
        if (x >= kW - 8 - 2 * kBtn && x < kW - 8 - kBtn) return 1;
        return 0;
    }
    int rowAt(int x, int y) const
    {
        if (x < 12 || x >= kW - 12 || y < listTop_ || y >= listTop_ + listH_) return -1;
        int i = first_ + (y - listTop_) / kRowH;
        return i < static_cast<int>(eng_.config().cheats.size()) ? i : -1;
    }
    void scrollBy(int d)
    {
        int maxFirst = std::max(0, static_cast<int>(eng_.config().cheats.size()) - rows_);
        first_ = std::clamp(first_ + d, 0, maxFirst);
    }

    void step()
    {
        eng_.tick();
        // Vecteur local : sous Windows, step() est rappelé pendant le déplacement de la fenêtre.
        std::vector<WinEvent> events;
        if (!win_.poll(events)) closed_ = true;
        for (auto& e : events) {
            switch (e.type) {
            case WinEvent::Close:
                closed_ = true;
                break;
            case WinEvent::MouseMove:
                mouseX_ = e.x;
                mouseY_ = e.y;
                break;
            case WinEvent::MouseLeave:
                mouseX_ = mouseY_ = -1;
                break;
            case WinEvent::Wheel:
                scrollBy(-e.value);
                break;
            case WinEvent::MouseDown:
                mouseX_ = e.x;
                mouseY_ = e.y;
                if (overButton(e.x, e.y) == 2)
                    closed_ = true;
                else if (overButton(e.x, e.y) == 1)
                    win_.minimize();
                else if (overMusic(e.x, e.y))
                    music_.setEnabled(!music_.enabled());
                else if (int r = rowAt(e.x, e.y); r >= 0)
                    eng_.trigger(static_cast<size_t>(r));
                break;
            case WinEvent::Key:
#ifndef _WIN32
                // Sans accès à /dev/input, les raccourcis fonctionnent quand la fenêtre a le focus.
                if (!eng_.globalHotkeys()) eng_.windowKey(cm::makeHotkey(hotkeyFromEvdev(e.value), static_cast<uint16_t>(e.mods)));
#endif
                break;
            }
        }
        const double t = now();
        if (eng_.triggerCount() != seenTrig_) {
            seenTrig_ = eng_.triggerCount();
            int i = eng_.lastTriggered();
            if (i >= 0 && i < static_cast<int>(flash_.size())) {
                flash_[static_cast<size_t>(i)] = t;
                if (i < first_) first_ = i; // garde le cheat déclenché visible
                if (i >= first_ + rows_) first_ = i - rows_ + 1;
            }
        }
        if (eng_.revision() != seenRev_) {
            seenRev_ = eng_.revision();
            msgTime_ = t;
        }
        if (t - lastFrame_ >= 1.0 / 40.0) {
            lastFrame_ = t;
            draw(t);
            win_.present(cv_.px.data());
            if (!opt_.screenshot.empty() && ++frames_ == 60) {
                saveScreenshot(opt_.screenshot);
                closed_ = true;
            }
        }
    }

    // PNG, ou PPM si le nom finit par .ppm.
    void saveScreenshot(const std::string& path)
    {
        const bool ppm = path.size() >= 4 && (path.compare(path.size() - 4, 4, ".ppm") == 0 ||
                                              path.compare(path.size() - 4, 4, ".PPM") == 0);
        FILE* f = std::fopen(path.c_str(), "wb");
        if (!f) return;
        if (ppm) {
            std::fprintf(f, "P6\n%d %d\n255\n", cv_.w, cv_.h);
            for (uint32_t p : cv_.px) {
                unsigned char c[3] = {static_cast<unsigned char>(p >> 16), static_cast<unsigned char>(p >> 8),
                                      static_cast<unsigned char>(p)};
                std::fwrite(c, 1, 3, f);
            }
        } else {
            const std::vector<unsigned char> data = cm::png::encodeRgb(cv_.px.data(), cv_.w, cv_.h);
            std::fwrite(data.data(), 1, data.size(), f);
        }
        std::fclose(f);
    }

    void draw(double t)
    {
        const auto& cfg = eng_.config();
        const Engine::Labels labels = eng_.labels();
        const float ft = static_cast<float>(t);
        const uint32_t white = 0xF2F4FF, dim = 0x7C83A8, panel = 0x0B0D1C;
        cv_.noClip();

        // Fond : dégradé vertical + lueur d'accent en haut.
        for (int y = 0; y < cv_.h; ++y) {
            uint32_t c = mix(0x0A0B18, 0x15102B, static_cast<float>(y) / static_cast<float>(cv_.h));
            float glow = std::max(0.f, 1.f - static_cast<float>(y) / 110.f);
            c = mix(c, accent_, glow * glow * 0.16f);
            std::fill_n(&cv_.px[static_cast<size_t>(y) * cv_.w], cv_.w, c);
        }
        // Starfield à parallaxe.
        const float dt = static_cast<float>(std::min(t - lastStars_, 0.1));
        lastStars_ = t;
        for (auto& s : stars_) {
            s.x -= s.speed * dt;
            if (s.x < 0) s.x += static_cast<float>(kW);
            float b = std::clamp(s.speed / 70.f, 0.15f, 1.f);
            cv_.add(static_cast<int>(s.x), static_cast<int>(s.y), 0xC8D4FF, b);
            if (s.speed > 45.f) cv_.add(static_cast<int>(s.x) + 1, static_cast<int>(s.y), 0xC8D4FF, b * 0.4f);
        }
        // Barres « copper » derrière le titre.
        for (int k = 0; k < (hasBanner_ ? 0 : 3); ++k) {
            float cy = 34.f + std::sin(ft * 1.3f + static_cast<float>(k) * 2.1f) * 20.f;
            for (int j = -7; j <= 7; ++j) {
                float a = (1.f - std::abs(static_cast<float>(j)) / 8.f) * 0.20f;
                int y = static_cast<int>(cy) + j;
                for (int x = 0; x < kW; ++x) cv_.add(x, y, accent_, a);
            }
        }
        if (hasBanner_) {
            // Logo personnalisé, centré, mélangé au fond selon son canal alpha.
            const int bw = cfg.bannerW, bh = cfg.bannerH, bx = (kW - bw) / 2, by = (sepY_ - bh) / 2;
            for (int y = 0; y < bh; ++y)
                for (int x = 0; x < bw; ++x) {
                    const uint8_t* p = &cfg.banner[(static_cast<size_t>(y) * bw + x) * 4];
                    if (p[3]) cv_.blend(bx + x, by + y, (static_cast<uint32_t>(p[0]) << 16) | (static_cast<uint32_t>(p[1]) << 8) | p[2],
                                        static_cast<float>(p[3]) / 255.f);
                }
        } else {
            // Titre.
            std::string title = cfg.title;
            int scale = textWidth(title, 2) <= kW - 32 ? 2 : 1;
            if (scale == 1) title = elide(title, kW - 32);
            int ty = scale == 2 ? 18 : 26;
            cv_.textCentered(kW / 2 + 2, ty + 2, title, 0x05060C, scale);
            cv_.textCentered(kW / 2, ty, title, white, scale, mix(accent_, white, 0.15f));
            cv_.textCentered(kW / 2, 58, labels.subtitle, mix(accent_, dim, 0.5f));
        }
        for (int x = 16; x < kW - 16; ++x) {
            float a = 0.25f + 0.75f * std::pow(std::max(0.f, std::sin(static_cast<float>(x) * 0.012f - ft * 1.5f)), 6.f);
            cv_.blend(x, sepY_, accent_, a);
        }

        // État du jeu.
        const bool on = labels.ready;
        const uint32_t green = 0x4DF08A, amber = 0xFFC247, red = 0xFF5D6C;
        float pulse = 0.55f + 0.45f * std::sin(ft * 5.f);
        cv_.disc(24, sepY_ + 20, 4, on ? green : amber, on ? 1.f : pulse);
        cv_.text(36, sepY_ + 12, labels.target, dim);
        cv_.text(36 + textWidth(labels.target), sepY_ + 12, elide(labels.targetName, 220), white);
        cv_.text(kW - 16 - textWidth(labels.status), sepY_ + 12, labels.status, on ? green : amber);

        // Liste des cheats.
        cv_.box(12, listTop_ - 4, kW - 24, listH_ + 8, panel, 0.72f, 0.72f);
        cv_.box(12, listTop_ - 4, kW - 24, listH_ + 8, accent_, 0.f, 0.28f);
        const int hover = rowAt(mouseX_, mouseY_);
        const int total = static_cast<int>(cfg.cheats.size());
        cv_.clip(14, listTop_, kW - 14, listTop_ + listH_);
        for (int r = 0; r < rows_ && first_ + r < total; ++r) {
            const int i = first_ + r;
            const auto& c = cfg.cheats[static_cast<size_t>(i)];
            const int y = listTop_ + r * kRowH;
            const bool act = eng_.active(static_cast<size_t>(i));
            if (i == hover) cv_.fill(14, y, kW - 28, kRowH, accent_, 0.10f);
            float fl = static_cast<float>(std::max(0.0, 1.0 - (t - flash_[static_cast<size_t>(i)]) / 0.45));
            if (fl > 0.f) cv_.fill(14, y, kW - 28, kRowH, accent_, fl * 0.35f);
            if (act) cv_.fill(14, y + 3, 3, kRowH - 6, green);
            // Touche.
            if (labels.keys) {
                std::string key = c.key == HotKey::None ? "—" : cm::hotkeyName(c.key);
                cv_.box(24, y + 3, keyW_, kRowH - 6, accent_, 0.10f, c.key == HotKey::None ? 0.25f : 0.75f);
                cv_.textCentered(24 + keyW_ / 2, y + 5, key, c.key == HotKey::None ? dim : mix(accent_, white, 0.45f));
            }
            // Nom.
            const int nameX = labels.keys ? 24 + keyW_ + 12 : 24;
            cv_.text(nameX, y + 5, elide(c.name, kW - nameX - 96), act ? white : mix(white, dim, 0.35f));
            // État.
            const int px = kW - 84, pw = 62;
            if (eng_.isToggle(static_cast<size_t>(i))) {
                cv_.box(px, y + 4, pw, kRowH - 8, act ? green : red, act ? 0.9f : 0.12f, act ? 0.9f : 0.6f);
                cv_.textCentered(px + pw / 2, y + 5, act ? "ON" : "OFF", act ? 0x06130B : red);
            } else {
                cv_.box(px, y + 4, pw, kRowH - 8, accent_, 0.08f + fl * 0.6f, 0.5f);
                cv_.textCentered(px + pw / 2, y + 5, "▶", mix(accent_, white, 0.3f));
            }
        }
        cv_.noClip();
        if (total > rows_) { // barre de défilement
            int trackH = listH_ - 4, thumbH = std::max(12, trackH * rows_ / total);
            int thumbY = listTop_ + 2 + (trackH - thumbH) * first_ / std::max(1, total - rows_);
            cv_.fill(kW - 17, thumbY, 2, thumbH, accent_, 0.7f);
        }

        // Message.
        if (!eng_.message().empty()) {
            float age = static_cast<float>(t - msgTime_);
            float a = age < 4.f ? 1.f : std::max(0.45f, 1.f - (age - 4.f) * 0.5f);
            cv_.textCentered(kW / 2, msgY_, elide(eng_.message(), kW - 32), mix(0x15102B, 0xFFE28A, a));
        }

        // Oscilloscope de la musique, derrière le scroller.
        if (music_.loaded()) {
            float sc[Music::kScope];
            music_.scope(sc, Music::kScope);
            int prev = 0;
            for (int x = 0; x < kW; ++x) {
                float v = sc[static_cast<size_t>(x) * (Music::kScope - 1) / (kW - 1)];
                int y = scrollY_ + 26 + static_cast<int>(std::clamp(v * 2.2f, -1.f, 1.f) * 24.f);
                if (x == 0) prev = y;
                for (int j = std::min(prev, y); j <= std::max(prev, y); ++j) cv_.add(x, j, accent_, 0.30f);
                prev = y;
            }
        }
        // Scroller sinusoïdal (texte 2x).
        {
            const int charW = 16;
            int count = 0;
            for (size_t i = 0; i < scrollText_.size();) {
                nextCodepoint(scrollText_, i);
                ++count;
            }
            const int totalW = std::max(1, count * charW);
            int offset = static_cast<int>(std::fmod(t * 90.0, static_cast<double>(totalW)));
            cv_.clip(0, scrollY_ - 6, kW, scrollY_ + 58);
            int x = -offset;
            // Deux passes pour boucler sans trou.
            for (int pass = 0; pass < 2 + kW / totalW; ++pass) {
                for (size_t i = 0; i < scrollText_.size(); x += charW) {
                    uint32_t cp = nextCodepoint(scrollText_, i);
                    if (x <= -charW || x >= kW) continue;
                    const uint8_t* g = glyph(cp);
                    for (int gx = 0; gx < 8; ++gx)
                        for (int sx = 0; sx < 2; ++sx) {
                            const int colX = x + gx * 2 + sx;
                            const int yo = static_cast<int>(std::sin(static_cast<float>(colX) * 0.022f + ft * 3.2f) * 9.f);
                            float edge = std::min(1.f, static_cast<float>(std::min(colX, kW - colX)) / 48.f);
                            if (edge <= 0.f) continue;
                            for (int gy = 0; gy < 16; ++gy)
                                if (g[gy] & (0x80 >> gx)) {
                                    uint32_t col = mix(white, accent_, static_cast<float>(gy) / 15.f);
                                    cv_.blend(colX, scrollY_ + 10 + gy * 2 + yo, col, edge);
                                    cv_.blend(colX, scrollY_ + 11 + gy * 2 + yo, col, edge);
                                }
                        }
                }
            }
            cv_.noClip();
        }

        // Barre du bas.
        cv_.fill(0, barY_, kW, cv_.h - barY_, 0x05060C, 0.55f);
        cv_.fill(0, barY_, kW, 1, accent_, 0.25f);
        cv_.text(12, barY_ + 5, labels.footer, dim);
        if (music_.loaded()) {
            const bool mon = music_.enabled(), hov = overMusic(mouseX_, mouseY_);
            cv_.box(kW - 78, barY_ + 3, 70, 20, accent_, hov ? 0.25f : 0.08f, mon ? 0.8f : 0.3f);
            cv_.textCentered(kW - 43, barY_ + 5, mon ? "♪ ON" : "♪ OFF", mon ? mix(accent_, white, 0.4f) : dim);
        }

        // Fenêtre sans bordure : cadre et boutons réduire / fermer dessinés ici.
        const int over = overButton(mouseX_, mouseY_);
        const int bxClose = kW - 6 - kBtn, bxMin = kW - 8 - 2 * kBtn;
        cv_.box(bxMin, 6, kBtn, kBtn, accent_, over == 1 ? 0.35f : 0.10f, 0.45f);
        cv_.fill(bxMin + 6, 6 + kBtn - 7, kBtn - 12, 2, over == 1 ? white : dim);
        cv_.box(bxClose, 6, kBtn, kBtn, over == 2 ? red : accent_, over == 2 ? 0.85f : 0.10f, 0.45f);
        for (int i = 0; i < 8; ++i)
            for (int k = 0; k < 2; ++k) {
                cv_.put(bxClose + 6 + i + k, 12 + i, over == 2 ? white : dim);
                cv_.put(bxClose + 13 - i + k, 12 + i, over == 2 ? white : dim);
            }
        for (int x = 0; x < kW; ++x) {
            cv_.blend(x, 0, accent_, 0.55f);
            cv_.blend(x, cv_.h - 1, accent_, 0.55f);
        }
        for (int y = 0; y < cv_.h; ++y) {
            cv_.blend(0, y, accent_, 0.55f);
            cv_.blend(kW - 1, y, accent_, 0.55f);
        }
    }
};

} // namespace

bool runGui(Engine& engine, std::atomic<bool>& quit, const GuiOptions& opt)
{
    Gui gui(engine, quit, opt);
    return gui.run();
}
