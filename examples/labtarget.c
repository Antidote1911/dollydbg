// Cible des tests du Labo : petites fonctions pures (compilées sans intégration ni optimisation entre elles).
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

#ifdef __SSE2__
#include <emmintrin.h>
#endif

#define NI __attribute__((noinline, noclone, used))

volatile int* sharedCounter;
int normalCounter = 0;

// Calculs déguisés.
NI uintptr_t mba_add(uintptr_t x, uintptr_t y) { volatile uintptr_t a = x ^ y, b = x & y; return a + 2 * b; }
NI uint32_t mba_mix(uint32_t x, uint32_t y) { volatile uint32_t a = x | 0x5A, b = x & 0x5A; return (a - b) + y * 3; }
NI uint32_t is_less(uint32_t x, uint32_t y) { return x < y; }
NI uint32_t modulo(uint32_t x) { return x % 97; }
NI uint32_t scramble(uint32_t x) { for (int i = 0; i < 4; i++) { x ^= x << 13; x *= 0x9E3779B1; x ^= x >> 17; } return x; }
NI uint32_t xorshift(uint32_t x) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; return x; }

// Transformations.
NI const char* greeting(void) { return "Bonjour, Labo !"; }
NI uint32_t fnv1a(const uint8_t* s, size_t n) { uint32_t h = 0x811C9DC5; for (size_t i = 0; i < n; i++) h = (h ^ s[i]) * 0x01000193; return h; }
NI void upper(char* s) { for (; *s; ++s) if (*s >= 'a' && *s <= 'z') *s -= 32; }
NI void encode(uint8_t* out, const uint8_t* in, size_t n) { for (size_t i = 0; i < n; i++) out[i] = (uint8_t)((in[i] ^ 0x42) + i); }
NI uint32_t always(const uint8_t* s) { (void)s; return 0x12345678; }

// Contrôle octet par octet, dans le désordre.
NI int check(const char* s)
{
    static const unsigned char want[6] = {'L' ^ 7, 'a' ^ 7, 'b' ^ 7, 'o' ^ 7, '!' ^ 7, '7' ^ 7};
    static const int order[6] = {3, 0, 5, 1, 4, 2};
    if (strlen(s) != 6) return 0;
    for (int i = 0; i < 6; i++)
        if ((s[order[i]] ^ 7) != want[order[i]]) return 0;
    return 1;
}

// Comparaison d'un bloc avec un mot déchiffré sur place : aucun appel à rejouer, et un effet extérieur si le mot est bon.
int unlocked = 0;
NI int unlock(const char* s)
{
    static const volatile unsigned char hidden[9] = {'s' ^ 0x51, 'e' ^ 0x52, 's' ^ 0x53, 'a' ^ 0x54, 'm' ^ 0x55, 'e' ^ 0x56, '4' ^ 0x57, '2' ^ 0x58, 0x59};
    volatile char word[9];
    for (int i = 0; i < 9; i++) word[i] = (char)(hidden[i] ^ (0x51 + i));
    uint64_t a, b;
    memcpy(&a, s, 8);
    memcpy(&b, (const char*)word, 8);
    if (a != b) return 0;
    unlocked = 1;
    return (int)write(1, "", 0) + 1;
}

// Longueur, puis deux blocs (ou un seul, vectoriel) ; texte comparé par strcmp ; mot transformé avant d'être comparé.
NI int licence(const char* s) { return strlen(s) == 16 && memcmp(s, "K7-blocs-Labo-42", 16) == 0; }
NI int password(const char* s) { return strcmp(s, "tournesol") == 0; }
NI int mixed(const char* s)
{
    volatile uint32_t key = 0x5A5A5A5A;
    uint32_t v;
    memcpy(&v, s, 4);
    return (v ^ key) + 1 == 0x12345678;
}
NI int hashed(const char* s) { return fnv1a((const uint8_t*)s, strlen(s)) == 0x12345678; }
NI int vectored(const char* s)
{
#ifdef __SSE2__
    const __m128i a = _mm_loadu_si128((const __m128i*)s), b = _mm_loadu_si128((const __m128i*)"seize-caracteres");
    return _mm_movemask_epi8(_mm_cmpeq_epi8(a, b)) == 0xFFFF;
#else
    return memcmp(s, "seize-caracteres", 16) == 0;
#endif
}

// Effets que le Labo doit retenir.
NI int touches_file(const char* s) { return (int)write(1, s, 1); }
#if defined(__x86_64__) && defined(__linux__)
// chdir par l'entrée 32 bits du noyau : le numéro 12 y désigne chdir, mais brk en 64 bits.
NI int touches_legacy(void) { int r; __asm__ volatile("int $0x80" : "=a"(r) : "a"(12), "b"(0) : "r8", "r9", "r10", "r11", "memory"); return r; }
#endif
NI int touches_shared(int v) { *sharedCounter = v; return v; }
NI int touches_memory(int v) { normalCounter = v; return v; }
NI int crashes(int v) { return *(volatile int*)(uintptr_t)(v & 0xFFF); }
NI int loops(int v) { for (volatile int i = 0; ; i++) if (i < 0) return v; }
NI int allocates(int v) { char* p = malloc(1 << 22); memset(p, v, 1 << 22); int r = p[1000]; free(p); return r; }

#ifdef __i386__
// Arguments en registres des programmes 32 bits : ecx ; ecx, edx ; eax, edx, ecx ; puis la suite sur la pile.
NI __attribute__((thiscall)) int this_sum(const int* self, int v) { return self[0] * 10 + v; }
NI __attribute__((fastcall)) int fast_sum(int a, int b, int c) { return a + 10 * b + 100 * c; }
NI __attribute__((regparm(3))) int reg_sum(int a, int b, int c, int d) { return a + 10 * b + 100 * c + 1000 * d; }
// Transmet ecx sans le lire lui-même.
NI __attribute__((thiscall)) int this_forward(const int* self, int v) { return this_sum(self, v + 1); }
// Pile seulement, malgré des instructions qui nomment ecx, edx et eax avant de les écrire.
NI int stack_sum(int a, int b) { __asm__ volatile("push %%ecx\n pop %%ecx\n or $-1, %%ecx\n sbb %%edx, %%edx\n and $0, %%eax" ::: "eax", "ecx", "edx"); return a + 10 * b; }
#endif

static NI int inner(int v) { return v + 1; }
NI void ready(void) { __asm__ volatile("nop"); }

int main(void)
{
#ifdef _WIN32
    sharedCounter = MapViewOfFile(CreateFileMappingA(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, 4096, 0), FILE_MAP_WRITE, 0, 0, 0);
#else
    sharedCounter = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
#endif
    *sharedCounter = 7;
    char typed[] = "LabX!7";
    if (check(typed)) return 2;
    char guess[] = "je-tente";
    if (unlock(guess)) return 4;
    if (inner(1) != 2) return 3;
    ready();
    // Le programme doit finir comme si rien ne s'était passé : pas d'enfant, mémoires inchangées.
    return normalCounter == 0 && *sharedCounter == 7 ? 42 : 1;
}
