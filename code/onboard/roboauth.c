/* PQ-RoboAuth robot-side verifier. See roboauth.h for the protocol. */
#include "roboauth.h"
#include "sha256.h"
#include <string.h>
#include "monocypher.h"
#include "monocypher-ed25519.h"
#if RA_ROOT_ALG == 2
#include "mldsa/api.h"
#elif RA_ROOT_ALG == 3
#include "slhdsa/api.h"
#endif

#define RA_NV_MAGIC 0x52414e56u  /* "RANV" */
#define RA_CLS_VELOCITY 2u       /* example data rule: velocity set-point, speed in cm/s */

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static int ct_eq(const uint8_t *a, const uint8_t *b, uint32_t n) {
    uint8_t d = 0;
    for (uint32_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

/* ---------------------------------------------------------------- HMAC-SHA256 */
void ra_hmac(const uint8_t key[32], const uint8_t *msg, uint32_t len, uint8_t out[32]) {
    uint8_t pad[64], inner[32];
    tb_sha256_ctx c;
    for (int i = 0; i < 64; i++) pad[i] = (uint8_t)((i < 32 ? key[i] : 0) ^ 0x36);
    tb_sha256_init(&c); tb_sha256_update(&c, pad, 64); tb_sha256_update(&c, msg, len); tb_sha256_final(&c, inner);
    for (int i = 0; i < 64; i++) pad[i] = (uint8_t)((i < 32 ? key[i] : 0) ^ 0x5c);
    tb_sha256_init(&c); tb_sha256_update(&c, pad, 64); tb_sha256_update(&c, inner, 32); tb_sha256_final(&c, out);
}

/* ---------------------------------------------------------------- root signature */
static int root_verify(const uint8_t *pk, const uint8_t *msg, uint32_t len, const uint8_t *sig) {
#if RA_ROOT_ALG == 1
    return crypto_ed25519_check(sig, pk, msg, len) == 0;
#elif RA_ROOT_ALG == 2
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig, RA_SIG_BYTES, msg, len, pk) == 0;
#else
    return PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_verify(sig, RA_SIG_BYTES, msg, len, pk) == 0;
#endif
}

int ra_base_verify(const uint8_t *pk, const uint8_t *msg, uint32_t len, const uint8_t *sig) {
    return root_verify(pk, msg, len, sig) ? RA_OK : RA_E_SIG;
}

int ra_base_sign(uint8_t *sig, const uint8_t *msg, uint32_t len, const uint8_t *sk) {
#if RA_ROOT_ALG == 1
    crypto_ed25519_sign(sig, sk, msg, len);
    return RA_OK;
#elif RA_ROOT_ALG == 2
    size_t n = 0;
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(sig, &n, msg, len, sk) == 0 ? RA_OK : RA_E_SIG;
#else
    (void)sig; (void)msg; (void)len; (void)sk;
    return RA_E_FORMAT;            /* SLH-DSA signing is not run on the robot */
#endif
}

/* ---------------------------------------------------------------- persistence */
int ra_nv_fault_inject = 0;

/* Returns 1 if the block is durable. The platform writes it atomically here
 * (two alternating copies with a sequence number). On failure the module enters
 * a fail-closed state for the rest of the boot. */
static int nv_commit(ra_state *s) {
    if (!s->nv_trusted) return 1;
    if (ra_nv_fault_inject) { s->nv_fault = 1; return 0; }
    s->nv->seq++;
    s->nv_writes++;
    return 1;
}

static int nv_is_revoked(const ra_state *s, uint32_t index) {
    return index < RA_MAX_TICKETS && ((s->nv->revoked[index >> 3] >> (index & 7)) & 1u);
}

/* ---------------------------------------------------------------- boot */
void ra_boot(ra_state *s, const uint8_t robot_id[8], const uint8_t fleet_id[8], const uint8_t *root_pk,
             const uint8_t k_robot[32], const uint8_t hazard_base[RA_CLASSES], ra_persist *nv,
             const uint8_t boot_id[RA_BOOT_ID], uint32_t now) {
    memset(s, 0, sizeof *s);
    memcpy(s->robot_id, robot_id, 8);
    memcpy(s->fleet_id, fleet_id, 8);
    memcpy(s->root_pk, root_pk, RA_PK_BYTES);
    memcpy(s->k_robot, k_robot, 32);
    memcpy(s->hazard_base, hazard_base, RA_CLASSES);
    s->nv_trusted = nv != 0;
    s->nv = nv ? nv : &s->ram;
    if (s->nv->magic != RA_NV_MAGIC) { memset(s->nv, 0, sizeof *s->nv); s->nv->magic = RA_NV_MAGIC; }
    s->nv->boot_counter++;
    if (!nv_commit(s)) s->nv->boot_counter--;
    memcpy(s->boot_id, boot_id, RA_BOOT_ID);
    s->ep_tokens = RA_EP_BUCKET;
    s->ep_refill_at = now + RA_EP_REFILL_S;
    s->last_now = now;
}

void ra_announce(const ra_state *s, uint32_t now, uint8_t out[RA_ANN_BYTES]) {
    uint8_t m[4 + 8 + 8 + RA_BOOT_ID + 4], t[32];
    uint32_t tm = now > s->nv->time_floor ? now : s->nv->time_floor;
    memcpy(m, "RAB1", 4); memcpy(m + 4, s->fleet_id, 8); memcpy(m + 12, s->robot_id, 8);
    memcpy(m + 20, s->boot_id, RA_BOOT_ID); wr32(m + 20 + RA_BOOT_ID, tm);
    ra_hmac(s->k_robot, m, sizeof m, t);
    memcpy(out, s->robot_id, 8); memcpy(out + 8, s->boot_id, RA_BOOT_ID);
    wr32(out + 8 + RA_BOOT_ID, tm); memcpy(out + 12 + RA_BOOT_ID, t, 16);
}

static int clock_ok(ra_state *s, uint32_t now) {
    if (now < s->last_now) return 0;                  /* time went backwards: fail closed */
    if (now < s->nv->time_floor) return 0;            /* robot clock behind a committed time */
    s->last_now = now;
    return 1;
}

/* ---------------------------------------------------------------- epoch */
/* Header: "RAE1" fleet_id[8] epoch e_start e_end n_tickets depth version pad[2] mroot[32] = 64 bytes */
static int prefilter_ok(const ra_state *s, const uint8_t hdr[RA_HDR_BYTES], const uint8_t *pre) {
    uint8_t m[4 + 8 + 32], t[32];
    if (!pre) return 0;
    memcpy(m, "RAE2", 4); memcpy(m + 4, s->robot_id, 8);
    tb_sha256(hdr, RA_HDR_BYTES, m + 12);
    ra_hmac(s->k_robot, m, sizeof m, t);
    return ct_eq(t, pre, RA_PRE_BYTES);
}

int ra_epoch(ra_state *s, const uint8_t hdr[RA_HDR_BYTES], const uint8_t *sig, const uint8_t *pre, uint32_t now) {
    if (s->nv_fault) return RA_E_PERSIST;
    if (!clock_ok(s, now)) return RA_E_CLOCK;
    if (memcmp(hdr, "RAE1", 4) != 0 || hdr[29] != RA_VERSION) return RA_E_FORMAT;
    if (memcmp(hdr + 4, s->fleet_id, 8) != 0) return RA_E_FLEET;
    uint32_t epoch = rd32(hdr + 12), e0 = rd32(hdr + 16), e1 = rd32(hdr + 20), n = rd32(hdr + 24);
    uint8_t depth = hdr[28];
    if (depth > RA_MAX_DEPTH || e1 <= e0 || n == 0 || n > RA_MAX_TICKETS) return RA_E_FORMAT;
    uint32_t need = 0;
    while ((1u << need) < n) need++;
    if (depth != need) return RA_E_FORMAT;            /* depth must be exactly ceil(log2 n) */
    /* rollback: never below the committed epoch; the same epoch only to re-install after boot */
    if (epoch < s->nv->highest_epoch) return RA_E_EPOCH;
    if (s->have_epoch && epoch <= s->epoch) return RA_E_EPOCH;
    if (now >= e1) return RA_E_EXPIRED;
    /* admission control: the expensive signature check is rate limited, unless the
     * header carries a valid per-robot prefilter tag from the authority */
    if (!prefilter_ok(s, hdr, pre)) {
        if (now >= s->ep_refill_at) {
            uint32_t add = 1 + (now - s->ep_refill_at) / RA_EP_REFILL_S;
            s->ep_tokens = (s->ep_tokens + add > RA_EP_BUCKET) ? RA_EP_BUCKET : s->ep_tokens + add;
            s->ep_refill_at = now + RA_EP_REFILL_S;
        }
        if (s->ep_tokens == 0) return RA_E_BUSY;
        s->ep_tokens--;
    }
    if (!root_verify(s->root_pk, hdr, RA_HDR_BYTES, sig)) return RA_E_SIG;
    /* commit before installing: an epoch is used only once it is durable */
    uint32_t old_he = s->nv->highest_epoch, old_tf = s->nv->time_floor, old_nr = s->nv->n_revoked;
    int fresh = epoch > s->nv->highest_epoch;
    if (fresh) { s->nv->highest_epoch = epoch; s->nv->n_revoked = 0; }
    if (now > s->nv->time_floor) s->nv->time_floor = now;
    if (!nv_commit(s)) {
        s->nv->highest_epoch = old_he; s->nv->time_floor = old_tf; s->nv->n_revoked = old_nr;
        return RA_E_PERSIST;
    }
    if (fresh) memset(s->nv->revoked, 0, sizeof s->nv->revoked);
    s->epoch = epoch; s->e_start = e0; s->e_end = e1; s->n_tickets = n; s->depth = depth;
    memcpy(s->mroot, hdr + 32, 32);
    s->have_epoch = 1;
    for (uint32_t i = 0; i < RA_SLOTS; i++) s->slot[i].used = 0;   /* tickets die with their epoch */
    return RA_OK;
}

/* ---------------------------------------------------------------- tickets */
/* Leaf: "RAT1" robot_id[8] ticket_id operator_id scope max_hazard rate pad[2]
 *       t_start t_end rev_hash[32] salt[16] = 84 bytes.
 * Leaf hash L_i = H(0x00 || i || leaf), inner node H(0x01 || L || R). */
int ra_ticket(ra_state *s, const uint8_t leaf[RA_LEAF_BYTES], const uint8_t *path,
              uint32_t index, uint32_t now) {
    if (s->nv_fault) return RA_E_PERSIST;
    if (!clock_ok(s, now)) return RA_E_CLOCK;
    if (!s->have_epoch) return RA_E_EPOCH;
    if (memcmp(leaf, "RAT1", 4) != 0) return RA_E_FORMAT;
    if (memcmp(leaf + 4, s->robot_id, 8) != 0) return RA_E_ROBOT;
    if (index >= s->n_tickets) return RA_E_INDEX;
    uint8_t node[32], buf[65], ib[5];
    tb_sha256_ctx c;
    ib[0] = 0x00; wr32(ib + 1, index);
    tb_sha256_init(&c); tb_sha256_update(&c, ib, 5); tb_sha256_update(&c, leaf, RA_LEAF_BYTES);
    tb_sha256_final(&c, node);
    uint8_t leaf_hash[32];
    memcpy(leaf_hash, node, 32);
    for (uint32_t d = 0; d < s->depth; d++) {
        buf[0] = 0x01;
        if ((index >> d) & 1) { memcpy(buf + 1, path + 32 * d, 32); memcpy(buf + 33, node, 32); }
        else                  { memcpy(buf + 1, node, 32); memcpy(buf + 33, path + 32 * d, 32); }
        tb_sha256(buf, 65, node);
    }
    if (!ct_eq(node, s->mroot, 32)) return RA_E_PATH;
    uint32_t tid = rd32(leaf + 12), t0 = rd32(leaf + 28), t1 = rd32(leaf + 32);
    if (t0 < s->e_start || t1 > s->e_end || t1 <= t0) return RA_E_FORMAT;
    if (now >= t1) return RA_E_EXPIRED;
    if (nv_is_revoked(s, index)) return RA_E_REVOKED;
    ra_slot *free_slot = 0;
    for (uint32_t i = 0; i < RA_SLOTS; i++) {
        ra_slot *t = &s->slot[i];
        if (t->used && t->ticket_id == tid) {
            /* ticket ids are unique per epoch: a different leaf under the same id is refused */
            if (!ct_eq(t->leaf_hash, leaf_hash, 32)) return RA_E_CONFLICT;
            /* idempotent: a second install keeps counter, rate and revocation state */
            return t->revoked ? RA_E_REVOKED : RA_OK;
        }
        if (!t->used && !free_slot) free_slot = t;
    }
    if (!free_slot)                       /* only expired or revoked slots may be reclaimed */
        for (uint32_t i = 0; i < RA_SLOTS && !free_slot; i++)
            if (s->slot[i].revoked || now >= s->slot[i].t_end) free_slot = &s->slot[i];
    if (!free_slot) return RA_E_FULL;
    ra_slot *t = free_slot;
    memset(t, 0, sizeof *t);
    t->ticket_id = tid; t->index = index; t->operator_id = rd32(leaf + 16); t->scope = rd32(leaf + 20);
    t->max_hazard = leaf[24]; t->rate = leaf[25]; t->t_start = t0; t->t_end = t1;
    memcpy(t->rev_hash, leaf + 36, 32);
    memcpy(t->leaf_hash, leaf_hash, 32);
    /* K_s = HMAC(K_r, "RAK1" || fleet || epoch || boot_id || leaf_hash) */
    uint8_t kin[4 + 8 + 4 + RA_BOOT_ID + 32];
    memcpy(kin, "RAK1", 4); memcpy(kin + 4, s->fleet_id, 8); wr32(kin + 12, s->epoch);
    memcpy(kin + 16, s->boot_id, RA_BOOT_ID); memcpy(kin + 16 + RA_BOOT_ID, leaf_hash, 32);
    ra_hmac(s->k_robot, kin, sizeof kin, t->ks);
    t->used = 1;
    return RA_OK;
}

static ra_slot *find(ra_state *s, uint32_t tid) {
    for (uint32_t i = 0; i < RA_SLOTS; i++)
        if (s->slot[i].used && s->slot[i].ticket_id == tid) return &s->slot[i];
    return 0;
}

int ra_revoke(ra_state *s, uint32_t ticket_id, const uint8_t secret[32]) {
    ra_slot *t = find(s, ticket_id);
    if (!t) return RA_E_UNKNOWN;
    uint8_t m[40], h[32];
    memcpy(m, "RAR1", 4); wr32(m + 4, ticket_id); memcpy(m + 8, secret, 32);
    tb_sha256(m, 40, h);
    if (!ct_eq(h, t->rev_hash, 32)) return RA_E_TOKEN;
    t->revoked = 1;                                    /* effective at once in RAM */
    if (!nv_is_revoked(s, t->index)) {
        s->nv->revoked[t->index >> 3] |= (uint8_t)(1u << (t->index & 7));
        s->nv->n_revoked++;
        if (!nv_commit(s)) {                           /* not durable: fail closed */
            s->nv->revoked[t->index >> 3] &= (uint8_t)~(1u << (t->index & 7));
            s->nv->n_revoked--;
            return RA_E_PERSIST;
        }
    }
    return RA_OK;
}

/* ---------------------------------------------------------------- hazard policy */
uint8_t ra_effective_hazard(const ra_state *s, uint8_t cls, uint8_t declared, const uint8_t *data, uint32_t len) {
    uint8_t h = declared;                               /* a declaration can only raise the hazard */
    if (cls < RA_CLASSES && s->hazard_base[cls] > h) h = s->hazard_base[cls];
    if (cls == RA_CLS_VELOCITY && len >= 2) {           /* example data rule: commanded speed */
        uint32_t v = rd16(data);
        if (v > 300 && h < 3) h = 3;
        else if (v > 150 && h < 2) h = 2;
    }
    return h;
}

/* ---------------------------------------------------------------- commands */
/* Wire: ticket_id counter class hazard len data[len] tag[16].
 * Tag = first 16 bytes of HMAC(K_s, C), C = "RAC1" || version || fleet || epoch || robot ||
 * boot_id || ticket_id || counter || class || hazard || len || data. */
int ra_command(ra_state *s, const uint8_t *msg, uint32_t len, uint32_t now) {
    if (s->nv_fault) return RA_E_PERSIST;
    if (!clock_ok(s, now)) return RA_E_CLOCK;
    if (len < RA_CMD_HDR + RA_TAG_BYTES) return RA_E_FORMAT;
    uint32_t dlen = rd16(msg + 10);
    if (dlen > RA_MAX_DATA || len != RA_CMD_HDR + dlen + RA_TAG_BYTES) return RA_E_FORMAT;
    ra_slot *t = find(s, rd32(msg));
    if (!t) return RA_E_UNKNOWN;
    if (t->revoked) return RA_E_REVOKED;
    if (now < t->t_start) return RA_E_NOT_YET;
    if (now >= t->t_end) return RA_E_EXPIRED;
    /* authenticate the canonical encoding before trusting any field */
#define RA_PREFIX (25u + RA_BOOT_ID)
    uint8_t buf[RA_PREFIX + RA_CMD_HDR + RA_MAX_DATA], tag[32];
    memcpy(buf, "RAC1", 4); buf[4] = RA_VERSION;
    memcpy(buf + 5, s->fleet_id, 8); wr32(buf + 13, s->epoch);
    memcpy(buf + 17, s->robot_id, 8); memcpy(buf + 25, s->boot_id, RA_BOOT_ID);
    memcpy(buf + RA_PREFIX, msg, RA_CMD_HDR + dlen);
    ra_hmac(t->ks, buf, RA_PREFIX + RA_CMD_HDR + dlen, tag);
    if (!ct_eq(tag, msg + RA_CMD_HDR + dlen, RA_TAG_BYTES)) return RA_E_TAG;
    uint32_t ctr = rd32(msg + 4);
    uint8_t cls = msg[8];
    if (cls >= RA_CLASSES || !((t->scope >> cls) & 1u)) return RA_E_SCOPE;
    if (ra_effective_hazard(s, cls, msg[9], msg + RA_CMD_HDR, dlen) > t->max_hazard) return RA_E_HAZARD;
    if (ctr <= t->last_ctr) return RA_E_REPLAY;
    if (t->rate_sec != now) { t->rate_sec = now; t->rate_cnt = 0; }
    if (t->rate_cnt >= t->rate) return RA_E_RATE;
    if (s->g_rate_sec != now) { s->g_rate_sec = now; s->g_rate_cnt = 0; }
    if (s->g_rate_cnt >= RA_GLOBAL_RATE) return RA_E_RATE;   /* robot-wide limit across tickets */
    s->g_rate_cnt++;
    t->rate_cnt++;
    t->last_ctr = ctr;
    return RA_OK;
}
