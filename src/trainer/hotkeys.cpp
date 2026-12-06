#include "hotkeys.hpp"

#include <algorithm>
#include <cctype>
#include <string>
#include <utility>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <linux/input.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#include <cstring>
#endif

using cm::HotKey;

#ifdef _WIN32

namespace {
int vkFor(HotKey k)
{
    int v = static_cast<int>(k);
    if (v >= 1 && v <= 12) return VK_F1 + (v - 1);
    if (v >= 20 && v <= 29) return VK_NUMPAD0 + (v - 20);
    if (v >= 40 && v <= 49) return '0' + (v - 40);
    if (v >= 60 && v <= 85) return 'A' + (v - 60);
    return 0;
}
} // namespace

HotkeyReader::HotkeyReader() = default;
HotkeyReader::~HotkeyReader() = default;

void HotkeyReader::init(const std::vector<HotKey>& keys, bool)
{
    keys_ = keys;
    prev_.assign(keys_.size(), false);
    global_ = true;
}

std::vector<HotKey> HotkeyReader::poll()
{
    std::vector<HotKey> out;
    uint16_t mods = 0;
    if (GetAsyncKeyState(VK_CONTROL) & 0x8000) mods |= cm::kHotkeyCtrl;
    if (GetAsyncKeyState(VK_MENU) & 0x8000) mods |= cm::kHotkeyAlt;
    if (GetAsyncKeyState(VK_SHIFT) & 0x8000) mods |= cm::kHotkeyShift;
    for (size_t i = 0; i < keys_.size(); ++i) {
        int vk = vkFor(cm::hotkeyBase(keys_[i]));
        bool down = vk && (GetAsyncKeyState(vk) & 0x8000);
        // Déclenché à l'appui de la touche, si les modificateurs sont exactement ceux demandés.
        if (down && !prev_[i] && mods == cm::hotkeyMods(keys_[i])) out.push_back(keys_[i]);
        prev_[i] = down;
    }
    return out;
}

#else

namespace {

termios g_oldTerm;

HotKey fromEvdev(int code)
{
    switch (code) {
    case KEY_F1: return HotKey::F1;
    case KEY_F2: return HotKey::F2;
    case KEY_F3: return HotKey::F3;
    case KEY_F4: return HotKey::F4;
    case KEY_F5: return HotKey::F5;
    case KEY_F6: return HotKey::F6;
    case KEY_F7: return HotKey::F7;
    case KEY_F8: return HotKey::F8;
    case KEY_F9: return HotKey::F9;
    case KEY_F10: return HotKey::F10;
    case KEY_F11: return HotKey::F11;
    case KEY_F12: return HotKey::F12;
    case KEY_KP0: return HotKey::Num0;
    case KEY_KP1: return static_cast<HotKey>(21);
    case KEY_KP2: return static_cast<HotKey>(22);
    case KEY_KP3: return static_cast<HotKey>(23);
    case KEY_KP4: return static_cast<HotKey>(24);
    case KEY_KP5: return static_cast<HotKey>(25);
    case KEY_KP6: return static_cast<HotKey>(26);
    case KEY_KP7: return static_cast<HotKey>(27);
    case KEY_KP8: return static_cast<HotKey>(28);
    case KEY_KP9: return static_cast<HotKey>(29);
    case KEY_0: return HotKey::Key0;
    default: break;
    }
    if (code >= KEY_1 && code <= KEY_9) return static_cast<HotKey>(41 + (code - KEY_1));
    static const int letters[26] = {KEY_A, KEY_B, KEY_C, KEY_D, KEY_E, KEY_F, KEY_G, KEY_H, KEY_I,
                                    KEY_J, KEY_K, KEY_L, KEY_M, KEY_N, KEY_O, KEY_P, KEY_Q, KEY_R,
                                    KEY_S, KEY_T, KEY_U, KEY_V, KEY_W, KEY_X, KEY_Y, KEY_Z};
    for (int i = 0; i < 26; ++i)
        if (letters[i] == code) return static_cast<HotKey>(60 + i);
    return HotKey::None;
}

bool testBit(const unsigned long* bits, int bit)
{
    constexpr int kBits = sizeof(unsigned long) * 8;
    return (bits[bit / kBits] >> (bit % kBits)) & 1;
}

// Touches de modification : un bit par touche physique (gauche / droite).
const std::pair<int, unsigned> kModKeys[] = {{KEY_LEFTCTRL, 1},  {KEY_RIGHTCTRL, 2},  {KEY_LEFTALT, 4},
                                             {KEY_RIGHTALT, 8},  {KEY_LEFTSHIFT, 16}, {KEY_RIGHTSHIFT, 32}};

unsigned modKeyBit(int code)
{
    for (auto& [key, bit] : kModKeys)
        if (key == code) return bit;
    return 0;
}

uint16_t modsOf(unsigned held)
{
    return static_cast<uint16_t>((held & 3 ? cm::kHotkeyCtrl : 0) | (held & 12 ? cm::kHotkeyAlt : 0) |
                                 (held & 48 ? cm::kHotkeyShift : 0));
}

// Modificateurs xterm d'une séquence CSI (« ESC [ 1 ; 5 P » = Ctrl+F1) : paramètre - 1,
// bit 0 = Maj, bit 1 = Alt, bit 2 = Ctrl.
uint16_t modsFromCsi(int param)
{
    const int m = param > 0 ? param - 1 : 0;
    return static_cast<uint16_t>((m & 1 ? cm::kHotkeyShift : 0) | (m & 2 ? cm::kHotkeyAlt : 0) |
                                 (m & 4 ? cm::kHotkeyCtrl : 0));
}

} // namespace

HotKey hotkeyFromEvdev(int code) { return fromEvdev(code); }

HotkeyReader::HotkeyReader() = default;

HotkeyReader::~HotkeyReader()
{
    for (int fd : fds_) ::close(fd);
    if (rawTerm_) ::tcsetattr(STDIN_FILENO, TCSANOW, &g_oldTerm);
}

void HotkeyReader::init(const std::vector<HotKey>& keys, bool terminal)
{
    keys_ = keys;
    // Claviers evdev (raccourcis globaux, nécessite root ou le groupe "input").
    for (int i = 0; i < 64; ++i) {
        std::string path = "/dev/input/event" + std::to_string(i);
        int fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;
        unsigned long bits[KEY_MAX / (sizeof(unsigned long) * 8) + 1] = {};
        if (::ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(bits)), bits) >= 0 && testBit(bits, KEY_A) && testBit(bits, KEY_F1)) {
            fds_.push_back(fd);
            // Modificateurs déjà enfoncés au lancement.
            unsigned long down[KEY_MAX / (sizeof(unsigned long) * 8) + 1] = {};
            if (::ioctl(fd, EVIOCGKEY(sizeof(down)), down) >= 0)
                for (auto& [key, bit] : kModKeys)
                    if (testBit(down, key)) held_ |= bit;
        } else
            ::close(fd);
    }
    global_ = !fds_.empty();
    // Terminal en mode brut (Ctrl+C reste actif).
    if (terminal && ::isatty(STDIN_FILENO) && ::tcgetattr(STDIN_FILENO, &g_oldTerm) == 0) {
        termios t = g_oldTerm;
        t.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
        t.c_cc[VMIN] = 0;
        t.c_cc[VTIME] = 0;
        if (::tcsetattr(STDIN_FILENO, TCSANOW, &t) == 0) rawTerm_ = true;
    }
}

std::vector<HotKey> HotkeyReader::poll()
{
    std::vector<HotKey> out;
    auto wanted = [&](HotKey k) { return std::find(keys_.begin(), keys_.end(), k) != keys_.end(); };
    auto add = [&](HotKey k) {
        if (k != HotKey::None && wanted(k) && std::find(out.begin(), out.end(), k) == out.end()) out.push_back(k);
    };
    for (int fd : fds_) {
        input_event ev[64];
        ssize_t n;
        while ((n = ::read(fd, ev, sizeof(ev))) > 0) {
            for (size_t i = 0; i < static_cast<size_t>(n) / sizeof(input_event); ++i) {
                if (ev[i].type != EV_KEY) continue;
                if (unsigned bit = modKeyBit(ev[i].code)) {
                    if (ev[i].value) held_ |= bit;
                    else held_ &= ~bit;
                } else if (ev[i].value == 1) {
                    add(cm::makeHotkey(fromEvdev(ev[i].code), modsOf(held_)));
                }
            }
        }
    }
    if (!rawTerm_) return out;
    char buf[64];
    ssize_t n = ::read(STDIN_FILENO, buf, sizeof(buf));
    if (n <= 0 || global_) return out; // evdev actif : le terminal est seulement vidé
    std::string s(buf, static_cast<size_t>(n));
    // Touches de fonction : « ESC O P..S », « ESC [ [ A..E » (console Linux), « ESC [ n ~ » et,
    // avec modificateurs, « ESC [ 1 ; m P..S » / « ESC [ n ; m ~ ».
    auto fkey = [](int n) { return static_cast<HotKey>(n); };
    size_t i = 0;
    while (i < s.size()) {
        if (s[i] == '\x1b') {
            ++i;
            if (i + 1 < s.size() && s[i] == 'O' && s[i + 1] >= 'P' && s[i + 1] <= 'S') {
                add(fkey(1 + s[i + 1] - 'P'));
                i += 2;
            } else if (i + 2 < s.size() && s[i] == '[' && s[i + 1] == '[' && s[i + 2] >= 'A' && s[i + 2] <= 'E') {
                add(fkey(1 + s[i + 2] - 'A'));
                i += 3;
            } else if (i < s.size() && s[i] == '[') {
                int params[2] = {0, 0}, np = 0;
                size_t j = i + 1;
                for (; j < s.size() && (std::isdigit(static_cast<unsigned char>(s[j])) || s[j] == ';'); ++j) {
                    if (s[j] == ';') ++np;
                    else if (np < 2) params[np] = std::min(params[np] * 10 + (s[j] - '0'), 999);
                }
                if (j >= s.size()) break; // séquence incomplète
                const char fin = s[j];
                i = j + 1;
                int f = 0;
                if (fin == '~') {
                    static const int codes[12] = {11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 23, 24};
                    for (int k = 0; k < 12; ++k)
                        if (codes[k] == params[0]) f = k + 1;
                } else if (fin >= 'P' && fin <= 'S' && params[0] == 1) {
                    f = 1 + fin - 'P';
                }
                if (f) add(cm::makeHotkey(fkey(f), modsFromCsi(params[1])));
            }
            continue;
        }
        char c = s[i++];
        if (c >= '0' && c <= '9') {
            add(static_cast<HotKey>(40 + (c - '0')));
            add(static_cast<HotKey>(20 + (c - '0')));
        } else if (c >= 'a' && c <= 'z') {
            add(static_cast<HotKey>(60 + (c - 'a')));
        } else if (c >= 'A' && c <= 'Z') {
            add(static_cast<HotKey>(60 + (c - 'A')));
        }
    }
    return out;
}

#endif
