// Symboles C++ conservés, sans DWARF. Deux classes homonymes, surcharges et un modèle.
namespace screen {
struct Item {
    explicit Item(int value);
    virtual int read() const;
    int pixels;
};
Item::Item(int value) : pixels(value) {}
int Item::read() const { return pixels; }
} // namespace screen

namespace catalog {
struct Item {
    Item();
    explicit Item(int value);
    virtual int count() const;
    virtual int total(const screen::Item& other, const Item* next) const;
    virtual void setPrice(int value);
    int quantity;
    int price;
};
Item::Item() : Item(1) {}
Item::Item(int value) : quantity(value), price(5) {}
int Item::count() const { return quantity; }
void Item::setPrice(int value) { price = value; }
int Item::total(const screen::Item& other, const Item* next) const { return quantity * price + other.pixels + next->price; }

template <class T> struct Bag {
    explicit Bag(T v) : value(v) {}
    virtual T get() const { return value; }
    T value;
};
template struct Bag<int>;
} // namespace catalog

// Deux vues qui se recouvrent ne permettent pas de conclure à deux champs indépendants.
struct Views {
    union { unsigned whole; unsigned char bytes[4]; } data;
    virtual unsigned word() const;
    virtual unsigned byte() const;
};
unsigned Views::word() const { return data.whole; }
unsigned Views::byte() const { return data.bytes[1]; }

int main(int argc, char**)
{
    catalog::Item first, second(argc);
    screen::Item other(argc);
    return first.total(other, &second) + catalog::Bag<int>(argc).get();
}
