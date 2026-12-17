/* Minimal runtime for the bare-metal Cortex-M4 build (no libc). */
#include <stddef.h>
void *memcpy(void *d, const void *s, size_t n) {
    unsigned char *dd = d; const unsigned char *ss = s;
    while (n--) *dd++ = *ss++;
    return d;
}
void *memset(void *d, int c, size_t n) {
    unsigned char *dd = d;
    while (n--) *dd++ = (unsigned char)c;
    return d;
}
void __aeabi_memcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memcpy4(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memcpy8(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memset(void *d, size_t n, int c) { memset(d, c, n); }
void __aeabi_memset4(void *d, size_t n, int c) { memset(d, c, n); }
void __aeabi_memset8(void *d, size_t n, int c) { memset(d, c, n); }
void __aeabi_memclr(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memclr4(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memclr8(void *d, size_t n) { memset(d, 0, n); }
void *memmove(void *d, const void *s, size_t n) {
    unsigned char *dd = d; const unsigned char *ss = s;
    if (dd < ss) { while (n--) *dd++ = *ss++; }
    else { dd += n; ss += n; while (n--) *--dd = *--ss; }
    return d;
}
int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
    for (size_t i = 0; i < n; i++) if (x[i] != y[i]) return x[i] - y[i];
    return 0;
}
/* Deterministic ML-DSA signing (FIPS 204 allows rnd = 0): the bare-metal build has no RNG. */
int PQCLEAN_randombytes(unsigned char *buf, size_t n) { while (n--) *buf++ = 0; return 0; }
/* Fixed pool for PQClean's hash contexts: 8 blocks of 256 bytes, no general heap. */
static unsigned char pool[8][256] __attribute__((aligned(8)));
static unsigned char pool_used[8];
unsigned int pool_peak;
void *malloc(size_t n) {
    if (n > 256) return 0;
    for (unsigned int i = 0; i < 8; i++)
        if (!pool_used[i]) { pool_used[i] = 1; if (i + 1 > pool_peak) pool_peak = i + 1; return pool[i]; }
    return 0;
}
void free(void *p) {
    for (unsigned int i = 0; i < 8; i++) if (p == pool[i]) pool_used[i] = 0;
}
void exit(int code) { (void)code; for (;;) { } }
