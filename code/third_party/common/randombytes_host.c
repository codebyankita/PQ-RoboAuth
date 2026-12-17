/* Host-only randombytes for key generation and signing in the ground emulator. */
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
int PQCLEAN_randombytes(uint8_t *buf, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t r = fread(buf, 1, n, f);
    fclose(f);
    return r == n ? 0 : -1;
}
