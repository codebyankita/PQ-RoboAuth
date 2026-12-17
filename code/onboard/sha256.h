#ifndef AP_SHA256_H
#define AP_SHA256_H
#include <stdint.h>
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; uint32_t fill; } tb_sha256_ctx;
void tb_sha256_init(tb_sha256_ctx *c);
void tb_sha256_update(tb_sha256_ctx *c, const void *data, uint32_t n);
void tb_sha256_final(tb_sha256_ctx *c, uint8_t out[32]);
void tb_sha256(const void *data, uint32_t n, uint8_t out[32]);
#endif
