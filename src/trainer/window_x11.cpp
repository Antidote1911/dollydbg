// Fenêtre X11 sans Xlib : le protocole est parlé directement sur le socket Unix, ce qui garde
// le trainer entièrement statique. Fonctionne aussi sous Wayland via XWayland.
#ifndef _WIN32
#include "window.hpp"

#include "sysuser.hpp"
#include "trainer.hpp"

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <fstream>

namespace {

struct Buf {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u16(uint16_t v)
    {
        b.push_back(static_cast<uint8_t>(v));
        b.push_back(static_cast<uint8_t>(v >> 8));
    }
    void u32(uint32_t v)
    {
        u16(static_cast<uint16_t>(v));
        u16(static_cast<uint16_t>(v >> 16));
    }
    void bytes(const void* p, size_t n)
    {
        auto* c = static_cast<const uint8_t*>(p);
        b.insert(b.end(), c, c + n);
    }
    void pad()
    {
        while (b.size() % 4) b.push_back(0);
    }
};

uint16_t rd16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t rd32(const uint8_t* p)
{
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

// Cherche le cookie MIT-MAGIC-COOKIE-1 de l'écran dans un fichier Xauthority.
bool readCookie(const std::string& path, const std::string& display, std::string* cookie)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::vector<uint8_t> d((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    size_t p = 0;
    auto field = [&](std::string* out) {
        if (p + 2 > d.size()) return false;
        size_t n = (static_cast<size_t>(d[p]) << 8) | d[p + 1];
        p += 2;
        if (p + n > d.size()) return false;
        out->assign(reinterpret_cast<const char*>(d.data() + p), n);
        p += n;
        return true;
    };
    bool found = false;
    while (p + 2 <= d.size()) {
        p += 2; // famille
        std::string addr, num, name, data;
        if (!field(&addr) || !field(&num) || !field(&name) || !field(&data)) break;
        if (name != "MIT-MAGIC-COOKIE-1") continue;
        if (num == display) {
            *cookie = data;
            return true;
        }
        if (num.empty() && !found) { // entrée générique
            *cookie = data;
            found = true;
        }
    }
    return found;
}

} // namespace

struct Window::Impl {
    int fd = -1;
    int w = 0, h = 0, scale = 1;
    uint32_t idBase = 0, idMask = 0, nextId = 0;
    uint32_t root = 0, win = 0, gc = 0;
    uint8_t depth = 24;
    size_t maxRequest = 65535 * 4; // octets
    uint32_t wmDelete = 0, wmProtocols = 0, moveResize = 0, changeState = 0;
    int drag[4] = {0, 0, 0, 0};
    std::vector<uint8_t> in;
    std::vector<uint32_t> scaled;
    bool dead = false;

    ~Impl()
    {
        if (fd >= 0) ::close(fd);
    }

    bool sendAll(const void* data, size_t n)
    {
        auto* p = static_cast<const uint8_t*>(data);
        while (n && !dead) {
            ssize_t r = ::send(fd, p, n, MSG_NOSIGNAL);
            if (r < 0 && errno == EINTR) continue;
            if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                pollfd pf = {fd, POLLOUT, 0};
                ::poll(&pf, 1, 1000);
                continue;
            }
            if (r <= 0) {
                dead = true;
                return false;
            }
            p += r;
            n -= static_cast<size_t>(r);
        }
        return !dead;
    }
    bool send(const Buf& b) { return sendAll(b.b.data(), b.b.size()); }

    bool recvAll(uint8_t* p, size_t n, int timeoutMs = 3000)
    {
        while (n) {
            pollfd pf = {fd, POLLIN, 0};
            if (::poll(&pf, 1, timeoutMs) <= 0) return false;
            ssize_t r = ::recv(fd, p, n, 0);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) return false;
            p += r;
            n -= static_cast<size_t>(r);
        }
        return true;
    }

    uint32_t newId() { return idBase | (nextId++ & idMask); }

    bool connectDisplay(std::string* displayNum)
    {
        const char* env = std::getenv("DISPLAY");
        if (!env || !*env) return false;
        std::string dpy = env;
        size_t colon = dpy.rfind(':');
        if (colon == std::string::npos) return false;
        std::string host = dpy.substr(0, colon);
        if (!host.empty() && host != "unix") return false; // écrans distants non gérés
        std::string num = dpy.substr(colon + 1);
        if (size_t dot = num.find('.'); dot != std::string::npos) num.resize(dot);
        if (num.empty() || num.find_first_not_of("0123456789") != std::string::npos) return false;
        *displayNum = num;
        const std::string path = "/tmp/.X11-unix/X" + num;
        for (int abstract = 0; abstract < 2; ++abstract) {
            int s = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (s < 0) return false;
            sockaddr_un a = {};
            a.sun_family = AF_UNIX;
            if (path.size() + 2 > sizeof(a.sun_path)) {
                ::close(s);
                return false;
            }
            std::memcpy(a.sun_path + abstract, path.data(), path.size());
            socklen_t len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + (abstract ? 1 : 1));
            if (::connect(s, reinterpret_cast<sockaddr*>(&a), len) == 0) {
                fd = s;
                return true;
            }
            ::close(s);
        }
        return false;
    }

    bool handshake(const std::string& displayNum, int* screenW, int* screenH)
    {
        std::string cookie;
        std::vector<std::string> files;
        if (const char* xa = std::getenv("XAUTHORITY"); xa && *xa) files.push_back(xa);
        if (const char* home = std::getenv("HOME"); home && *home) files.push_back(std::string(home) + "/.Xauthority");
        if (auto u = sessionUser(); !u.home.empty()) files.push_back(u.home + "/.Xauthority");
        for (auto& f : files)
            if (readCookie(f, displayNum, &cookie)) break;

        const std::string authName = cookie.empty() ? "" : "MIT-MAGIC-COOKIE-1";
        Buf b;
        b.u8('l');
        b.u8(0);
        b.u16(11);
        b.u16(0);
        b.u16(static_cast<uint16_t>(authName.size()));
        b.u16(static_cast<uint16_t>(cookie.size()));
        b.u16(0);
        b.bytes(authName.data(), authName.size());
        b.pad();
        b.bytes(cookie.data(), cookie.size());
        b.pad();
        if (!send(b)) return false;

        uint8_t head[8];
        if (!recvAll(head, 8) || head[0] != 1) return false;
        std::vector<uint8_t> s(static_cast<size_t>(rd16(head + 6)) * 4);
        if (s.size() < 32 || !recvAll(s.data(), s.size())) return false;
        idBase = rd32(&s[4]);
        idMask = rd32(&s[8]);
        const size_t vendorLen = rd16(&s[16]);
        maxRequest = static_cast<size_t>(rd16(&s[18])) * 4;
        const int numScreens = s[20], numFormats = s[21];
        if (s[22] != 0 || numScreens < 1) return false; // ordre d'octets image : petit-boutiste attendu
        size_t p = 32 + ((vendorLen + 3) & ~size_t(3));
        const size_t formats = p;
        p += static_cast<size_t>(numFormats) * 8;
        if (p + 40 > s.size()) return false;
        root = rd32(&s[p]);
        *screenW = rd16(&s[p + 20]);
        *screenH = rd16(&s[p + 22]);
        const uint32_t rootVisual = rd32(&s[p + 32]);
        depth = s[p + 38];
        const int numDepths = s[p + 39];
        // Le rendu suppose 32 bits par pixel et un visuel TrueColor 0xRRGGBB.
        bool bppOk = false;
        for (int i = 0; i < numFormats; ++i)
            if (s[formats + static_cast<size_t>(i) * 8] == depth && s[formats + static_cast<size_t>(i) * 8 + 1] == 32) bppOk = true;
        if (!bppOk) return false;
        p += 40;
        for (int dI = 0; dI < numDepths; ++dI) {
            if (p + 8 > s.size()) return false;
            const size_t nVis = rd16(&s[p + 2]);
            p += 8;
            for (size_t v = 0; v < nVis; ++v, p += 24) {
                if (p + 24 > s.size()) return false;
                if (rd32(&s[p]) == rootVisual)
                    return s[p + 4] == 4 /* TrueColor */ && rd32(&s[p + 8]) == 0xFF0000 && rd32(&s[p + 12]) == 0x00FF00 &&
                           rd32(&s[p + 16]) == 0x0000FF;
            }
        }
        return false;
    }

    uint32_t internAtom(const char* name)
    {
        const size_t n = std::strlen(name);
        Buf b;
        b.u8(16);
        b.u8(0);
        b.u16(static_cast<uint16_t>(2 + (n + 3) / 4));
        b.u16(static_cast<uint16_t>(n));
        b.u16(0);
        b.bytes(name, n);
        b.pad();
        if (!send(b)) return 0;
        // Aucune fenêtre n'existe encore : la seule réponse possible est celle-ci (ou une erreur).
        uint8_t r[32];
        if (!recvAll(r, 32) || r[0] != 1) return 0;
        return rd32(r + 8);
    }

    // Message client adressé au gestionnaire de fenêtres (via la fenêtre racine).
    void wmMessage(uint32_t type, const uint32_t data[5])
    {
        if (!type) return;
        Buf b;
        b.u8(25); // SendEvent
        b.u8(0);
        b.u16(11);
        b.u32(root);
        b.u32(0x80000 | 0x100000); // SubstructureNotify | SubstructureRedirect
        b.u8(33);                  // ClientMessage
        b.u8(32);
        b.u16(0);
        b.u32(win);
        b.u32(type);
        for (int i = 0; i < 5; ++i) b.u32(data[i]);
        send(b);
    }

    void property(uint32_t prop, uint32_t type, uint8_t format, const void* data, size_t units)
    {
        const size_t bytes = units * (format / 8);
        Buf b;
        b.u8(18);
        b.u8(0);
        b.u16(static_cast<uint16_t>(6 + (bytes + 3) / 4));
        b.u32(win);
        b.u32(prop);
        b.u32(type);
        b.u8(format);
        b.u8(0);
        b.u16(0);
        b.u32(static_cast<uint32_t>(units));
        b.bytes(data, bytes);
        b.pad();
        send(b);
    }
};

Window::Window() = default;
Window::~Window() { close(); }
void Window::setIdleCallback(std::function<void()>) {}

void Window::setDragArea(int x0, int y0, int x1, int y1)
{
    if (!d_) return;
    d_->drag[0] = x0;
    d_->drag[1] = y0;
    d_->drag[2] = x1;
    d_->drag[3] = y1;
}

void Window::minimize()
{
    if (!d_) return;
    const uint32_t data[5] = {3 /* IconicState */, 0, 0, 0, 0};
    d_->wmMessage(d_->changeState, data);
}

bool Window::open(int width, int height, const std::string& title, const uint32_t* icon48)
{
    if (d_) return false;
    auto* d = new Impl;
    std::string num;
    int sw = 0, sh = 0;
    if (!d->connectDisplay(&num) || !d->handshake(num, &sw, &sh)) {
        delete d;
        return false;
    }
    const uint32_t utf8 = d->internAtom("UTF8_STRING");
    const uint32_t netName = d->internAtom("_NET_WM_NAME");
    d->wmProtocols = d->internAtom("WM_PROTOCOLS");
    d->wmDelete = d->internAtom("WM_DELETE_WINDOW");
    d->moveResize = d->internAtom("_NET_WM_MOVERESIZE");
    d->changeState = d->internAtom("WM_CHANGE_STATE");
    const uint32_t motif = d->internAtom("_MOTIF_WM_HINTS");
    const uint32_t netIcon = d->internAtom("_NET_WM_ICON");
    if (d->dead || !d->wmProtocols || !d->wmDelete) {
        delete d;
        return false;
    }
    // Écrans haute densité : agrandissement entier (pixels nets, façon démo).
    d->scale = 1;
    if (const char* sc = std::getenv("CHEATMAGIC_SCALE"))
        d->scale = std::atoi(sc);
    else if (sh >= 1800 && sw >= width * 3)
        d->scale = 2;
    if (d->scale < 1 || d->scale > 4) d->scale = 1;
    d->w = width;
    d->h = height;
    const int pw = width * d->scale, ph = height * d->scale;

    d->win = d->newId();
    Buf b;
    b.u8(1); // CreateWindow
    b.u8(0); // profondeur : celle du parent
    b.u16(10);
    b.u32(d->win);
    b.u32(d->root);
    b.u16(static_cast<uint16_t>(sw > pw ? (sw - pw) / 2 : 0));
    b.u16(static_cast<uint16_t>(sh > ph ? (sh - ph) / 2 : 0));
    b.u16(static_cast<uint16_t>(pw));
    b.u16(static_cast<uint16_t>(ph));
    b.u16(0);
    b.u16(1);                 // InputOutput
    b.u32(0);                 // visuel du parent
    b.u32(0x0002 | 0x0800);   // pixel de fond + masque d'événements
    b.u32(0x000000);
    // KeyPress | ButtonPress | LeaveWindow | PointerMotion | Exposure | StructureNotify
    b.u32(0x1 | 0x4 | 0x20 | 0x40 | 0x8000 | 0x20000);
    d->send(b);

    d->property(39 /* WM_NAME */, 31 /* STRING */, 8, title.data(), title.size());
    if (utf8 && netName) d->property(netName, utf8, 8, title.data(), title.size());
    static const char cls[] = "dollydebug-trainer\0DollydebugTrainer";
    d->property(67 /* WM_CLASS */, 31, 8, cls, sizeof(cls));
    d->property(d->wmProtocols, 4 /* ATOM */, 32, &d->wmDelete, 1);
    uint32_t hints[18] = {};
    hints[0] = 16 | 32 | 4; // PMinSize | PMaxSize | PPosition : fenêtre de taille fixe
    hints[5] = hints[7] = static_cast<uint32_t>(pw);
    hints[6] = hints[8] = static_cast<uint32_t>(ph);
    d->property(40 /* WM_NORMAL_HINTS */, 41 /* WM_SIZE_HINTS */, 32, hints, 18);

    if (motif) { // pas de décorations : la fenêtre dessine sa propre barre de titre
        const uint32_t mwm[5] = {2 /* MWM_HINTS_DECORATIONS */, 0, 0, 0, 0};
        d->property(motif, motif, 32, mwm, 5);
    }
    if (netIcon && icon48) {
        std::vector<uint32_t> ic(2 + 48 * 48);
        ic[0] = ic[1] = 48;
        std::memcpy(&ic[2], icon48, 48 * 48 * 4);
        d->property(netIcon, 6 /* CARDINAL */, 32, ic.data(), ic.size());
    }

    d->gc = d->newId();
    Buf g;
    g.u8(55); // CreateGC
    g.u8(0);
    g.u16(4);
    g.u32(d->gc);
    g.u32(d->win);
    g.u32(0);
    d->send(g);

    Buf m;
    m.u8(8); // MapWindow
    m.u8(0);
    m.u16(2);
    m.u32(d->win);
    d->send(m);
    if (d->dead) {
        delete d;
        return false;
    }
    d_ = d;
    return true;
}

void Window::close()
{
    delete d_;
    d_ = nullptr;
}

bool Window::poll(std::vector<WinEvent>& events)
{
    if (!d_ || d_->dead) return false;
    auto& in = d_->in;
    for (;;) {
        uint8_t tmp[4096];
        ssize_t r = ::recv(d_->fd, tmp, sizeof(tmp), MSG_DONTWAIT);
        if (r > 0) {
            in.insert(in.end(), tmp, tmp + r);
            continue;
        }
        if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) d_->dead = true;
        if (r < 0 && errno == EINTR) continue;
        break;
    }
    size_t p = 0;
    const int sc = d_->scale;
    while (in.size() - p >= 32) {
        const uint8_t* e = in.data() + p;
        size_t len = 32;
        if (e[0] == 1) { // réponse (inattendue) : on saute sa partie variable
            len += static_cast<size_t>(rd32(e + 4)) * 4;
            if (in.size() - p < len) break;
        }
        p += len;
        const int x = static_cast<int16_t>(rd16(e + 24)) / sc, y = static_cast<int16_t>(rd16(e + 26)) / sc;
        switch (e[0] & 0x7F) {
        case 2: // KeyPress : keycode X11 = code evdev + 8
        {
            // État X11 : ShiftMask = 1, ControlMask = 4, Mod1Mask (Alt) = 8.
            const uint32_t st = rd16(e + 28);
            const int mods = (st & 4 ? cm::kHotkeyCtrl : 0) | (st & 8 ? cm::kHotkeyAlt : 0) | (st & 1 ? cm::kHotkeyShift : 0);
            events.push_back({WinEvent::Key, x, y, e[1] - 8, mods});
            break;
        }
        case 4: // ButtonPress
            if (e[1] == 1 && x >= d_->drag[0] && x < d_->drag[2] && y >= d_->drag[1] && y < d_->drag[3]) {
                // Déplacement confié au gestionnaire de fenêtres (_NET_WM_MOVERESIZE), après
                // avoir relâché la capture implicite du pointeur.
                Buf u;
                u.u8(27); // UngrabPointer
                u.u8(0);
                u.u16(2);
                u.u32(rd32(e + 4));
                d_->send(u);
                const uint32_t data[5] = {rd16(e + 20), rd16(e + 22), 8 /* MOVE */, 1, 1};
                d_->wmMessage(d_->moveResize, data);
            } else if (e[1] == 1)
                events.push_back({WinEvent::MouseDown, x, y});
            if (e[1] == 4) events.push_back({WinEvent::Wheel, x, y, 1});
            if (e[1] == 5) events.push_back({WinEvent::Wheel, x, y, -1});
            break;
        case 6:
            events.push_back({WinEvent::MouseMove, x, y});
            break;
        case 8:
            events.push_back({WinEvent::MouseLeave});
            break;
        case 33: // ClientMessage
            if (rd32(e + 8) == d_->wmProtocols && rd32(e + 12) == d_->wmDelete) events.push_back({WinEvent::Close});
            break;
        default:
            break;
        }
    }
    in.erase(in.begin(), in.begin() + static_cast<std::ptrdiff_t>(p));
    return !d_->dead;
}

void Window::present(const uint32_t* pixels)
{
    if (!d_ || d_->dead) return;
    const int sc = d_->scale, pw = d_->w * sc, ph = d_->h * sc;
    const uint32_t* src = pixels;
    if (sc > 1) {
        d_->scaled.resize(static_cast<size_t>(pw) * ph);
        for (int y = 0; y < ph; ++y) {
            uint32_t* row = &d_->scaled[static_cast<size_t>(y) * pw];
            if (y % sc) {
                std::memcpy(row, row - pw, static_cast<size_t>(pw) * 4);
                continue;
            }
            const uint32_t* s = pixels + static_cast<size_t>(y / sc) * d_->w;
            for (int x = 0; x < pw; ++x) row[x] = s[x / sc];
        }
        src = d_->scaled.data();
    }
    // PutImage par bandes, pour rester sous la taille maximale d'une requête.
    const size_t rowBytes = static_cast<size_t>(pw) * 4;
    int rowsPer = static_cast<int>((d_->maxRequest - 24) / rowBytes);
    if (rowsPer < 1) return;
    for (int y = 0; y < ph && !d_->dead; y += rowsPer) {
        const int rows = std::min(rowsPer, ph - y);
        Buf b;
        b.u8(72); // PutImage
        b.u8(2);  // ZPixmap
        b.u16(static_cast<uint16_t>(6 + rows * pw));
        b.u32(d_->win);
        b.u32(d_->gc);
        b.u16(static_cast<uint16_t>(pw));
        b.u16(static_cast<uint16_t>(rows));
        b.u16(0);
        b.u16(static_cast<uint16_t>(y));
        b.u8(0);
        b.u8(d_->depth);
        b.u16(0);
        d_->send(b);
        d_->sendAll(src + static_cast<size_t>(y) * pw, static_cast<size_t>(rows) * rowBytes);
    }
}
#endif
