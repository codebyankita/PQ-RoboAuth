/* PQ-RoboAuth: amortized post-quantum command authorization for
 * microcontroller-class robots (robot-side verifier).
 *
 * Trust chain
 *   fleet root key (offline, ML-DSA-44)
 *     signs one 64-byte EPOCH HEADER per epoch. The header commits, through a
 *     domain-separated Merkle tree whose leaves bind their index, to every
 *     TICKET issued in that epoch (one leaf per robot/operator authorization).
 *   ticket (84 bytes + index + Merkle path)
 *     names one robot, one operator, a command-class scope, a hazard ceiling,
 *     a rate limit, a validity window and a revocation hash.
 *   session key (boot-bound)
 *     K_s = HMAC-SHA256(K_r, "RAK1" || fleet || epoch || boot_id || leaf_hash).
 *     The robot derives it from its provisioned master key K_r; the fleet
 *     authority derives the same key for the operator. boot_id is a fresh
 *     128-bit value from the platform's random number generator on every boot,
 *     so commands recorded before a reboot verify after it only with
 *     probability about 2^-128 per boot pair.
 *   command
 *     12-byte wire header + data + 16-byte tag over the canonical encoding
 *     C = "RAC1" || ver || fleet || epoch || robot || boot_id || ticket_id ||
 *         counter || class || hazard || len || data   (all integers little-endian).
 *
 * Persistent (non-volatile, rollback-protected) state: highest installed epoch,
 * boot counter, time floor and a revocation bitmap indexed by ticket position
 * in the current epoch tree (512 bytes, up to 4096 tickets per epoch).
 * No persistent write happens on the per-command path. If a persistent write
 * fails, the module fails closed: it rejects every later install and command
 * of the boot with RA_E_PERSIST.
 */
#ifndef ROBOAUTH_H
#define ROBOAUTH_H
#include <stdint.h>

#define RA_VERSION      1u
#define RA_SLOTS        8u
#define RA_MAX_TICKETS  4096u    /* per epoch; bounds the revocation bitmap */
#define RA_BOOT_ID      16u      /* random boot identifier */
#define RA_PRE_BYTES    16u      /* optional per-robot epoch prefilter tag */
#define RA_ANN_BYTES    44u      /* boot announcement: robot boot_id time tag */
#define RA_GLOBAL_RATE  50u      /* accepted commands per second, all tickets together */
#define RA_HDR_BYTES    64u
#define RA_LEAF_BYTES   84u
#define RA_CMD_HDR      12u      /* ticket_id u32, counter u32, class u8, hazard u8, len u16 */
#define RA_TAG_BYTES    16u
#define RA_MAX_DATA     200u
#define RA_MAX_DEPTH    12u
#define RA_CLASSES      32u
#define RA_EP_BUCKET    3u       /* epoch-verification attempts held in the bucket */
#define RA_EP_REFILL_S  60u      /* one attempt is added every 60 s of robot time */

#ifndef RA_ROOT_ALG
#define RA_ROOT_ALG 2           /* 1 Ed25519 (classical baseline), 2 ML-DSA-44, 3 SLH-DSA-SHA2-128s */
#endif
#if RA_ROOT_ALG == 1
#define RA_PK_BYTES 32u
#define RA_SIG_BYTES 64u
#elif RA_ROOT_ALG == 2
#define RA_PK_BYTES 1312u
#define RA_SIG_BYTES 2420u
#else
#define RA_PK_BYTES 32u
#define RA_SIG_BYTES 7856u
#endif

enum {
    RA_OK = 0, RA_E_FORMAT, RA_E_FLEET, RA_E_SIG, RA_E_EPOCH, RA_E_ROBOT, RA_E_PATH, RA_E_FULL,
    RA_E_UNKNOWN, RA_E_REVOKED, RA_E_NOT_YET, RA_E_EXPIRED, RA_E_SCOPE, RA_E_HAZARD, RA_E_REPLAY,
    RA_E_RATE, RA_E_TAG, RA_E_CLOCK, RA_E_TOKEN, RA_E_BUSY, RA_E_INDEX, RA_E_CONFLICT, RA_E_PERSIST
};

/* Non-volatile state. The platform must store it atomically (for example two
 * alternating copies with a sequence number) in memory an attacker cannot roll
 * back (secure element, OTP-backed monotonic counter, or trusted flash). */
typedef struct {
    uint32_t magic;
    uint32_t seq;                     /* incremented on every commit */
    uint32_t highest_epoch;
    uint32_t boot_counter;
    uint32_t time_floor;              /* robot time must never be below this */
    uint32_t n_revoked;               /* number of bits set below (for monitoring) */
    uint8_t  revoked[RA_MAX_TICKETS / 8]; /* bit i: ticket at index i of highest_epoch revoked */
} ra_persist;

typedef struct {
    uint32_t ticket_id, index, operator_id, scope, t_start, t_end, last_ctr;
    uint32_t rate_sec, rate_cnt;
    uint8_t  max_hazard, rate, used, revoked;
    uint8_t  rev_hash[32];
    uint8_t  leaf_hash[32];           /* detects two different tickets with one id */
    uint8_t  ks[32];
} ra_slot;

typedef struct {
    uint8_t  k_robot[32];
    uint8_t  robot_id[8];
    uint8_t  fleet_id[8];
    uint8_t  boot_id[RA_BOOT_ID];
    uint8_t  root_pk[RA_PK_BYTES];
    uint8_t  mroot[32];
    uint8_t  hazard_base[RA_CLASSES]; /* robot-side hazard of each command class */
    uint32_t epoch, e_start, e_end, n_tickets, last_now;
    uint32_t ep_tokens, ep_refill_at;
    uint32_t g_rate_sec, g_rate_cnt;  /* robot-wide command rate */
    uint32_t nv_writes;               /* persistent commits made (for evaluation) */
    uint8_t  depth, have_epoch, nv_trusted, nv_fault;
    ra_persist *nv;                   /* trusted block, or &ram when there is none */
    ra_persist ram;                   /* volatile stand-in used without trusted persistence */
    ra_slot  slot[RA_SLOTS];
} ra_state;

/* Boot. The platform passes 16 fresh bytes from its hardware random number
 * generator as boot_id. With trusted persistence (nv != NULL) the boot counter is
 * also incremented and committed. boot_id is public: the robot sends an
 * authenticated boot announcement (ra_announce) so that the authority can derive
 * the new session keys. */
void ra_boot(ra_state *s, const uint8_t robot_id[8], const uint8_t fleet_id[8], const uint8_t *root_pk,
             const uint8_t k_robot[32], const uint8_t hazard_base[RA_CLASSES], ra_persist *nv,
             const uint8_t boot_id[RA_BOOT_ID], uint32_t now);
/* Boot announcement: robot_id[8] boot_id[16] time[4] tag[16], tag =
 * Trunc128(HMAC(K_r, "RAB1" || fleet || robot || boot_id || time)). */
void ra_announce(const ra_state *s, uint32_t now, uint8_t out[RA_ANN_BYTES]);
/* Epoch install. pre may be NULL; if it is the per-robot tag
 * Trunc128(HMAC(K_r, "RAE2" || robot || SHA256(hdr))) the header skips the
 * admission bucket (the signature is still verified). */
int  ra_epoch(ra_state *s, const uint8_t hdr[RA_HDR_BYTES], const uint8_t *sig, const uint8_t *pre, uint32_t now);
int  ra_ticket(ra_state *s, const uint8_t leaf[RA_LEAF_BYTES], const uint8_t *path,
               uint32_t index, uint32_t now);
int  ra_command(ra_state *s, const uint8_t *msg, uint32_t len, uint32_t now);
int  ra_revoke(ra_state *s, uint32_t ticket_id, const uint8_t secret[32]);
/* Robot-side hazard of a command: max(declared, class base, data rule). */
uint8_t ra_effective_hazard(const ra_state *s, uint8_t cls, uint8_t declared, const uint8_t *data, uint32_t len);

/* Baselines measured with the same toolchain. */
int  ra_base_verify(const uint8_t *pk, const uint8_t *msg, uint32_t len, const uint8_t *sig);
int  ra_base_sign(uint8_t *sig, const uint8_t *msg, uint32_t len, const uint8_t *sk);
void ra_hmac(const uint8_t key[32], const uint8_t *msg, uint32_t len, uint8_t out[32]);
/* Test hook: while non-zero, every persistent commit fails. */
extern int ra_nv_fault_inject;
#endif
