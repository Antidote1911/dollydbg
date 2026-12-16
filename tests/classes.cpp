// Classes C++ d'un programme sans symboles (tests/classes.lua) : héritage simple, multiple et virtuel, classe abstraite,
// modèle, redéfinition d'une méthode de la bibliothèque.
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <string>

namespace geo {
class Shape {
public:
    explicit Shape(int id) : id_(id) {}
    virtual ~Shape() { std::printf("shape %d gone\n", id_); }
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
    Box(int id, int side, int depth) : Square(id, side), depth_(depth), label_("box") {}
    int area() const override { return side_ * depth_ * 6 + edges(); }
    int edges() const override { return depth_ + 12; }

private:
    int depth_;
    std::string label_;
};
} // namespace geo

struct Clickable {
    virtual ~Clickable() = default;
    virtual int click(int at) { return at + 3; }
    int hits = 1;
};
struct Drawable {
    virtual ~Drawable() = default;
    virtual int draw(int depth) { return depth * 5; }
    int layer = 2;
};
struct Button : Clickable, Drawable {
    int click(int at) override { return at * hits + layer; }
    int draw(int depth) override { return depth - layer * hits; }
    int extra = 7;
};
struct Node {
    virtual int visit() { return 1; }
    int tag = 4;
};
struct Left : virtual Node { int visit() override { return tag + 2; } };
struct Right : virtual Node { int right = 6; };
struct Both : Left, Right { int visit() override { return tag * right; } };

template <class T> struct Holder {
    explicit Holder(T v) : value(v) {}
    virtual T get() { return value + T(9); }
    T value;
};
struct Failure : std::exception {
    const char* what() const noexcept override { return "custom failure"; }
};

#if defined(__GNUC__)
#define KEEP __attribute__((noinline, noipa))
#else
#define KEEP __declspec(noinline)
#endif
KEEP int measure(const geo::Shape* s) { return s->area() + s->edges(); }
KEEP int press(Clickable* c, Drawable* d) { return c->click(4) + d->draw(5); }
KEEP int look(Node* n, Holder<int>* h, std::exception* e) { return n->visit() + h->get() + e->what()[0]; }

int main(int argc, char**)
{
    geo::Shape* shapes[] = {new geo::Square(1, argc + 1), new geo::Box(2, argc + 2, 3)};
    int total = 0;
    for (geo::Shape* s : shapes) total += measure(s);
    auto* button = new Button;
    Both both;
    Holder<int> holder(argc);
    Failure failure;
    total += press(button, button) + look(&both, &holder, &failure);
    for (geo::Shape* s : shapes) delete s;
    delete static_cast<Drawable*>(button);
    std::printf("%d\n", total);
    return 0;
}
