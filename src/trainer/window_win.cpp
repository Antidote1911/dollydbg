#ifdef _WIN32
#include "window.hpp"

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <windowsx.h>

struct Window::Impl {
    HWND hwnd = nullptr;
    int w = 0, h = 0;
    bool tracking = false;
    bool modal = false;
    RECT drag = {0, 0, 0, 0};
    std::vector<WinEvent> events;
    std::function<void()> idle;
    const uint32_t* last = nullptr;

    void blit(HDC dc, const uint32_t* px)
    {
        BITMAPINFO bi = {};
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = w;
        bi.bmiHeader.biHeight = -h; // haut vers le bas
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        SetDIBitsToDevice(dc, 0, 0, static_cast<DWORD>(w), static_cast<DWORD>(h), 0, 0, 0, static_cast<UINT>(h), px, &bi,
                          DIB_RGB_COLORS);
    }

    static LRESULT CALLBACK proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
    {
        auto* d = reinterpret_cast<Impl*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (!d) return DefWindowProcW(hwnd, msg, wp, lp);
        switch (msg) {
        case WM_CLOSE:
            d->events.push_back({WinEvent::Close});
            return 0;
        case WM_ERASEBKGND:
            return 1;
        case WM_NCHITTEST: {
            // Fenêtre sans bordure : la zone de titre dessinée se comporte comme une vraie barre.
            POINT pt = {GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
            ScreenToClient(hwnd, &pt);
            return PtInRect(&d->drag, pt) ? HTCAPTION : HTCLIENT;
        }
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(hwnd, &ps);
            if (d->last) d->blit(dc, d->last);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_LBUTTONDOWN:
            d->events.push_back({WinEvent::MouseDown, GET_X_LPARAM(lp), GET_Y_LPARAM(lp)});
            return 0;
        case WM_MOUSEMOVE:
            if (!d->tracking) {
                TRACKMOUSEEVENT t = {sizeof(t), TME_LEAVE, hwnd, 0};
                TrackMouseEvent(&t);
                d->tracking = true;
            }
            d->events.push_back({WinEvent::MouseMove, GET_X_LPARAM(lp), GET_Y_LPARAM(lp)});
            return 0;
        case WM_MOUSELEAVE:
            d->tracking = false;
            d->events.push_back({WinEvent::MouseLeave});
            return 0;
        case WM_MOUSEWHEEL:
            d->events.push_back({WinEvent::Wheel, 0, 0, GET_WHEEL_DELTA_WPARAM(wp) > 0 ? 1 : -1});
            return 0;
        case WM_ENTERSIZEMOVE:
        case WM_ENTERMENULOOP:
            d->modal = true;
            SetTimer(hwnd, 1, 15, nullptr);
            return 0;
        case WM_EXITSIZEMOVE:
        case WM_EXITMENULOOP:
            d->modal = false;
            KillTimer(hwnd, 1);
            return 0;
        case WM_TIMER:
            if (d->modal && d->idle) d->idle();
            return 0;
        default:
            break;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
};

Window::Window() = default;
Window::~Window() { close(); }

void Window::setIdleCallback(std::function<void()> cb)
{
    if (d_) d_->idle = std::move(cb);
}

void Window::setDragArea(int x0, int y0, int x1, int y1)
{
    if (d_) d_->drag = {x0, y0, x1, y1};
}

void Window::minimize()
{
    if (d_) ShowWindow(d_->hwnd, SW_MINIMIZE);
}

bool Window::open(int width, int height, const std::string& title, const uint32_t*)
{
    if (d_) return false;
    HINSTANCE inst = GetModuleHandleW(nullptr);
    WNDCLASSW wc = {};
    wc.lpfnWndProc = Impl::proc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512) /* IDC_ARROW */);
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(1)); // resources/trainer.rc
    if (!wc.hIcon) wc.hIcon = LoadIconW(nullptr, MAKEINTRESOURCEW(32512) /* IDI_APPLICATION */);
    wc.lpszClassName = L"DollydebugTrainer";
    RegisterClassW(&wc);

    int n = MultiByteToWideChar(CP_UTF8, 0, title.c_str(), -1, nullptr, 0);
    std::wstring wtitle(static_cast<size_t>(n > 0 ? n : 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, title.c_str(), -1, wtitle.data(), n);

    const DWORD style = WS_POPUP | WS_SYSMENU | WS_MINIMIZEBOX; // sans bordure, réductible
    const int ww = width, wh = height;
    const int x = (GetSystemMetrics(SM_CXSCREEN) - ww) / 2, y = (GetSystemMetrics(SM_CYSCREEN) - wh) / 2;
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, wtitle.c_str(), style, x > 0 ? x : 0, y > 0 ? y : 0, ww, wh, nullptr,
                                nullptr, inst, nullptr);
    if (!hwnd) return false;
    d_ = new Impl;
    d_->hwnd = hwnd;
    d_->w = width;
    d_->h = height;
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(d_));
    ShowWindow(hwnd, SW_SHOWNORMAL);
    return true;
}

void Window::close()
{
    if (!d_) return;
    SetWindowLongPtrW(d_->hwnd, GWLP_USERDATA, 0);
    DestroyWindow(d_->hwnd);
    delete d_;
    d_ = nullptr;
}

bool Window::poll(std::vector<WinEvent>& events)
{
    if (!d_) return false;
    MSG msg;
    while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    events.insert(events.end(), d_->events.begin(), d_->events.end());
    d_->events.clear();
    return true;
}

void Window::present(const uint32_t* pixels)
{
    if (!d_) return;
    d_->last = pixels;
    if (IsIconic(d_->hwnd)) return;
    HDC dc = GetDC(d_->hwnd);
    d_->blit(dc, pixels);
    ReleaseDC(d_->hwnd, dc);
}
#endif
