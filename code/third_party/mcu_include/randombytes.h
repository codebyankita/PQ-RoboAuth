/* Bare-metal stub: the onboard build only verifies, so no randomness is needed. */
#ifndef PQCLEAN_RANDOMBYTES_H
#define PQCLEAN_RANDOMBYTES_H
#include <stdint.h>
#include <stddef.h>
#define randombytes PQCLEAN_randombytes
int randombytes(uint8_t *output, size_t n);
#endif
