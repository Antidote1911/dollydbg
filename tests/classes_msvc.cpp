// Classes au format de Visual C++ (tests/classes_msvc.lua), compilées par clang sans la bibliothèque de Microsoft.
using size_t = decltype(sizeof 0);
extern "C" __declspec(dllimport) void __stdcall ExitProcess(unsigned);
extern "C" int _fltused = 0;
extern "C" int _purecall() { return 0; }

// Table de type_info, que chaque description de type désigne : clang la croit toujours dans la bibliothèque.
__asm__(".section .rdata,\"dr\"\n.globl \"??_7type_info@@6B@\"\n\"??_7type_info@@6B@\":\n.quad 0\n.text\n");

static char arena[4096];
static size_t used;
__declspec(noinline) void* operator new(size_t n)
{
    void* p = arena + used;
    used += (n + 15) & ~size_t(15);
    return p;
}
__declspec(noinline) void operator delete(void* p) noexcept { *static_cast<volatile char*>(p) = 0; }
__declspec(noinline) void operator delete(void* p, size_t n) noexcept { static_cast<volatile char*>(p)[n - 1] = 0; }

namespace geo {
class Shape {
public:
    explicit Shape(int id) : id_(id) {}
    virtual ~Shape() { id_ = -1; }
    virtual int area() const = 0;
    virtual int edges() const { return id_ ^ 0x55; }

protected:
    int id_;
};
class Square : public Shape {
public:
    Square(int id, int side) : Shape(id), side_(side) {}
    int area() const override { return side_ * side_; }

protected:
    int side_;
};
class Box final : public Square {
public:
    Box(int id, int side, int depth) : Square(id, side), depth_(depth) {}
    int area() const override { return side_ * depth_ * 6 + 1; }
    int edges() const override { return depth_ + 12; }

private:
    int depth_, spare_[5] = {};
};
} // namespace geo
struct Clickable { virtual int click(int at) { return at + 3; } int hits = 1; };
struct Drawable { virtual int draw(int depth) { return depth * 5; } int layer = 2; };
struct Button : Clickable, Drawable {
    int click(int at) override { return at * hits + layer; }
    int draw(int depth) override { return depth - layer; }
};
template <class T> struct Holder { virtual T get() { return value + T(9); } T value = 4; };

__declspec(noinline) int measure(const geo::Shape* s) { return s->area() + s->edges(); }
__declspec(noinline) int press(Clickable* c, Drawable* d, Holder<int>* h) { return c->click(4) + d->draw(5) + h->get(); }

extern "C" void start()
{
    geo::Shape* shapes[] = {new geo::Square(1, 4), new geo::Box(2, 5, 3)};
    auto* button = new Button;
    auto* holder = new Holder<int>;
    int total = 0;
    for (geo::Shape* s : shapes) total += measure(s);
    total += press(button, button, holder);
    for (geo::Shape* s : shapes) delete s;
    ExitProcess(static_cast<unsigned>(total) & 0x7F);
}
