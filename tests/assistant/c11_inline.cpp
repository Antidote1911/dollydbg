[[gnu::always_inline]] inline int averagePerItem(int total, int count)
{
    return total / count;
}

[[gnu::noinline]] int displayAverage(int total, int count)
{
    return averagePerItem(total, count);
}

int main(int argc, char**)
{
    return displayAverage(100, argc - 1) + 1;
}
