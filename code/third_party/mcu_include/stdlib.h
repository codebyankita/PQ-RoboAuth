/* Minimal stdlib.h for the bare-metal build. PQClean's SHA-2/SHA-3 incremental
 * contexts call malloc/free; onboard/mcu_rt.c serves them from a fixed pool. */
#ifndef MCU_STDLIB_H
#define MCU_STDLIB_H
#include <stddef.h>
void *malloc(size_t n);
void free(void *p);
void exit(int code);
#endif
