// Défi 5 : résultat faux. La somme en centimes déborde un int 32 bits et devient négative.
#include <cstdio>

struct Item {
    const char* name;
    int priceCents;
    int quantity;
};

int totalCents(const Item* items, int n)
{
    int total = 0;
    for (int i = 0; i < n; ++i) total += items[i].priceCents * items[i].quantity;
    return total;
}

int main()
{
    const Item cart[] = {{"serveur", 950000000, 1}, {"baie", 1300000000, 1}, {"câbles", 1500, 40}};
    std::printf("total : %d centimes\n", totalCents(cart, 3));
    return 0;
}
