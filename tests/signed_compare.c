// Les deux formes compilées (saut ou combinaison de bits) doivent donner la même comparaison.
#include <limits.h>
#include <stdbool.h>

#define COMPARE(T, name, op)                                         \
    __attribute__((noinline)) bool name(T a, T b)                    \
    {                                                                \
        T diff;                                                      \
        bool overflow = __builtin_sub_overflow(a, b, &diff);         \
        return (a == b) op ((diff < 0) != overflow);                 \
    }
COMPARE(signed char, le8, |)
COMPARE(short, le16, |)
COMPARE(int, le32, |)
COMPARE(long long, le64, |)
COMPARE(int, leBranch, ||)

__attribute__((noinline)) bool otherSign(int a, int b, int c)
{
    int diff;
    return __builtin_sub_overflow(a, b, &diff) != (c < 0);
}

int main(void)
{
    for (int a = SCHAR_MIN; a <= SCHAR_MAX; ++a)
        for (int b = SCHAR_MIN; b <= SCHAR_MAX; ++b)
            if (le8(a, b) != (a <= b)) return 1;
    const int values[] = {INT_MIN, -1, 0, 1, INT_MAX};
    for (unsigned i = 0; i < 5; ++i)
        for (unsigned j = 0; j < 5; ++j) {
            int a = values[i], b = values[j];
            if (le32(a, b) != (a <= b) || leBranch(a, b) != (a <= b)) return 2;
        }
    return !le16(SHRT_MIN, SHRT_MAX) || le16(SHRT_MAX, SHRT_MIN) ||
           !le64(LLONG_MIN, LLONG_MAX) || le64(LLONG_MAX, LLONG_MIN) || otherSign(1, 2, 0);
}
