/*
 * pq-measure: instruction counts, peak stack and code size of the vendored
 * post-quantum libraries on Cortex-M4, M33 and M7, run under QEMU (MPS2
 * boards, -icount). Measurement only; see README.md. Never flashed.
 * One operation group per build (OP_*), so that size differences between
 * builds give the flash cost of each group.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

void semihost_exit(int code);
void semihost_puts(const char *s);

/* ---- counter: SysTick under -icount, calibrated against a known loop ---- */
#define SYST_CSR (*(volatile uint32_t *)0xE000E010u)
#define SYST_RVR (*(volatile uint32_t *)0xE000E014u)
#define SYST_CVR (*(volatile uint32_t *)0xE000E018u)
static volatile uint32_t wraps;
void SysTick_Handler(void) { wraps++; }

static uint64_t ticks(void) {
    uint32_t w, v;
    do {
        w = wraps;
        v = SYST_CVR;
    } while (w != wraps);
    return ((uint64_t)w << 24) + (0xFFFFFFu - v);
}

static void counter_start(void) {
    SYST_RVR = 0xFFFFFFu;
    SYST_CVR = 0;
    SYST_CSR = 0x7u; /* processor clock, interrupt, enable */
    /* Writing CVR clears it; the reload value is loaded on the next tick.
     * Start counting from there so that ticks() never goes backwards. */
    while (SYST_CVR == 0u) {
    }
    wraps = 0;
}

/* 2 instructions per iteration. */
__attribute__((noinline)) static void spin(uint32_t n) {
    __asm__ volatile("1: subs %0, %0, #1\n bne 1b" : "+r"(n) : : "cc");
}

static uint64_t ticks_per_minsn; /* ticks per 1e6 instructions */

static void calibrate(void) {
    uint64_t t0 = ticks();
    spin(4000000u);
    uint64_t t1 = ticks();
    ticks_per_minsn = (t1 - t0) / 8u;
}

static uint64_t to_insns(uint64_t t) { return (t * 1000000u) / ticks_per_minsn; }

/* ---- stack painting ---- */
extern uint32_t _sstack;
#define PAINT 0xC5C5C5C5u

__attribute__((noinline)) static void paint(void) {
    uint32_t sp;
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    for (uint32_t *p = &_sstack; (uint32_t)p < sp - 64; p++) *p = PAINT;
}

static uint32_t peak_from(uint32_t base_sp) {
    uint32_t *p = &_sstack;
    while (*p == PAINT) p++;
    return base_sp - (uint32_t)p;
}

/* ---- output ---- */
static void put_u(uint64_t v) {
    char buf[24];
    int i = 23;
    buf[i] = 0;
    do {
        buf[--i] = (char)('0' + v % 10u);
        v /= 10u;
    } while (v);
    semihost_puts(&buf[i]);
}

static void report(const char *name, uint64_t t, uint32_t stack) {
    semihost_puts("RESULT ");
    semihost_puts(name);
    semihost_puts(" insns=");
    put_u(to_insns(t));
    semihost_puts(" stack=");
    put_u(stack);
    semihost_puts("\n");
}

#define MEASURE(name, call)                                                    \
    do {                                                                       \
        uint32_t sp_;                                                          \
        paint();                                                               \
        __asm__ volatile("mov %0, sp" : "=r"(sp_));                            \
        uint64_t t0_ = ticks();                                                \
        int rc_ = (call);                                                      \
        uint64_t t1_ = ticks();                                                \
        if (rc_ != 0) {                                                        \
            semihost_puts("FAIL " name "\n");                                  \
            return 1;                                                          \
        }                                                                      \
        report(name, t1_ - t0_, peak_from(sp_));                               \
    } while (0)

/* Deterministic bytes for measurement (not a random source). */
static uint64_t xs = 0x9E3779B97F4A7C15ull;
int seds_pq_randombytes(uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        xs ^= xs << 13;
        xs ^= xs >> 7;
        xs ^= xs << 17;
        out[i] = (uint8_t)xs;
    }
    return 0;
}

#if defined(OP_KEM)
#define MLK_CONFIG_FILE "seds_mlkem_config.h"
#include "mlkem-native/mlkem_native.h"
static uint8_t pk[1184], sk[2400], ct[1088], ss1[32], ss2[32];
static int run(void) {
    MEASURE("mlkem768_keypair", seds_mlkem768_keypair(pk, sk));
    MEASURE("mlkem768_enc", seds_mlkem768_enc(ct, ss1, pk));
    MEASURE("mlkem768_dec", seds_mlkem768_dec(ss2, ct, sk));
    if (memcmp(ss1, ss2, 32) != 0) return 1;
    /* Constant-time check on the model: decapsulating a tampered
     * ciphertext (implicit rejection) must execute exactly as many
     * instructions as a valid one. */
    uint64_t t0 = ticks();
    (void)seds_mlkem768_dec(ss2, ct, sk);
    uint64_t t1 = ticks();
    ct[17] ^= 0x01;
    uint64_t t2 = ticks();
    (void)seds_mlkem768_dec(ss2, ct, sk);
    uint64_t t3 = ticks();
    semihost_puts("CT mlkem768_dec valid=");
    put_u(to_insns(t1 - t0));
    semihost_puts(" tampered=");
    put_u(to_insns(t3 - t2));
    semihost_puts(memcmp(ss1, ss2, 32) != 0 ? " rejected\n" : " NOT-REJECTED\n");
    return 0;
}
#elif defined(OP_DSA) || defined(OP_DSA_VERIFY)
#define MLD_CONFIG_FILE "seds_mldsa_config.h"
#include "mldsa-native/mldsa_native.h"
static uint8_t pk[1312], sk[2560], sig[2420];
static const uint8_t msg[64] = {1, 2, 3};
#if defined(OP_DSA)
static int run(void) {
    MEASURE("mldsa44_keypair", seds_mldsa44_keypair(pk, sk));
    MEASURE("mldsa44_sign", seds_mldsa44_signature(sig, msg, sizeof msg, NULL, 0, sk));
    MEASURE("mldsa44_verify", seds_mldsa44_verify(sig, msg, sizeof msg, NULL, 0, pk));
    return 0;
}
#else
/* Verify only: what a bootloader links, verifying a valid ACVP signature
 * (an ACVP case: 7,872-byte message, 243-byte context). */
#include "kat_vec.h"
static int verify_valid(void) {
    return seds_mldsa44_verify(kat_dsa_sig, kat_dsa_msg, kat_dsa_msg_len, kat_dsa_ctx,
                               kat_dsa_ctx_len, kat_dsa_pk);
}
static int run(void) {
    (void)pk; (void)sk; (void)sig; (void)msg;
    MEASURE("mldsa44_verify_only", verify_valid());
    return 0;
}
#endif
#elif defined(OP_SLH_VERIFY)
#include "slhdsa-c/slh_dsa.h"
#include "slh_vec.h"
static int verify(void) {
    return slh_verify(slh_msg, sizeof slh_msg, slh_sig, sizeof slh_sig, NULL, 0,
                      slh_pk, &slh_dsa_sha2_128s) == 1 ? 0 : 1;
}
static int run(void) {
    MEASURE("slhdsa_sha2_128s_verify", verify());
    return 0;
}
#elif defined(OP_SHA256)
#include "slhdsa-c/sha2_api.h"
/* 64 KB from flash, as a bootloader hashes an image slot. */
static const uint8_t image[64 * 1024] = {0x5A};
static uint8_t md[32];
static int hash64k(void) {
    sha2_256(md, image, sizeof image);
    return 0;
}
static int run(void) {
    MEASURE("sha256_64KiB", hash64k());
    return 0;
}
#elif defined(OP_KAT)
/* Known-answer check on the target model: one ACVP case per operation. */
#define MLK_CONFIG_FILE "seds_mlkem_config.h"
#include "mlkem-native/mlkem_native.h"
#undef MLK_CONFIG_FILE
#include "kat_vec.h"
int seds_mldsa44_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *ctx,
                        size_t ctxlen, const uint8_t *pk);
static uint8_t ek[1184], dk[2400], c[1088], k[32];
static int check(const char *name, int ok) {
    semihost_puts(ok ? "KAT ok " : "KAT FAIL ");
    semihost_puts(name);
    semihost_puts("\n");
    return ok ? 0 : 1;
}
static int run(void) {
    int bad = 0;
    bad |= check("mlkem768_keygen", seds_mlkem768_keypair_derand(ek, dk, kat_kem_seed) == 0 &&
                                        memcmp(ek, kat_kem_ek, sizeof ek) == 0 &&
                                        memcmp(dk, kat_kem_dk, sizeof dk) == 0);
    bad |= check("mlkem768_encaps", seds_mlkem768_enc_derand(c, k, kat_enc_ek, kat_enc_m) == 0 &&
                                        memcmp(c, kat_enc_c, sizeof c) == 0 &&
                                        memcmp(k, kat_enc_k, sizeof k) == 0);
    bad |= check("mlkem768_decaps", seds_mlkem768_dec(k, kat_dec0_c, kat_dec0_dk) == 0 &&
                                        memcmp(k, kat_dec0_k, sizeof k) == 0);
    bad |= check("mlkem768_decaps_rejection", seds_mlkem768_dec(k, kat_dec1_c, kat_dec1_dk) == 0 &&
                                                  memcmp(k, kat_dec1_k, sizeof k) == 0);
    bad |= check("mldsa44_verify", seds_mldsa44_verify(kat_dsa_sig, kat_dsa_msg, kat_dsa_msg_len,
                                                       kat_dsa_ctx, kat_dsa_ctx_len, kat_dsa_pk) == 0);
    static uint8_t bad_sig[2420];
    memcpy(bad_sig, kat_dsa_sig, sizeof bad_sig);
    bad_sig[100] ^= 1;
    bad |= check("mldsa44_verify_rejects", seds_mldsa44_verify(bad_sig, kat_dsa_msg, kat_dsa_msg_len,
                                                               kat_dsa_ctx, kat_dsa_ctx_len, kat_dsa_pk) != 0);
    return bad;
}
#else
static int run(void) { return 0; }
#endif

int main(void) {
    counter_start();
    calibrate();
    semihost_puts("CAL ticks_per_minsn=");
    put_u(ticks_per_minsn);
    semihost_puts("\n");
    return run();
}
