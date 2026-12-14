// ============================================================================
// benchmarks/competitors/fd_linux_h2h.c — Real Firedancer Linux x86_64 Baselines
// ============================================================================
// Links directly against Firedancer's own compiled AVX2 static libraries
// (`libfd_reedsol.a`, `libfd_ballet.a`, `libfd_util.a`, pinned `1cd3b41c`,
// built with `make MACHINE=linux_clang_haswell lib`) to measure exact local
// head-to-head baselines on the SAME Linux x86_64 machine as `solana-engine`:
//   1. Firedancer `fd_reedsol` 32+32 Encode (1024B shreds, 1C)
//   2. Firedancer `fd_reedsol` 32+32 Recover (16 lost data shreds, 1C)
//   3. Firedancer `fd_sha256_hash` (64B Merkle/PoH + 1024B shred, 1C)
//   4. Firedancer `fd_ed25519_verify` + `fd_ed25519_verify_batch8` (128B tx, 1C)
// ============================================================================

#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ballet/ed25519/fd_ed25519.h"
#include "ballet/reedsol/fd_reedsol.h"
#include "ballet/sha256/fd_sha256.h"
#include "ballet/sha512/fd_sha512.h"

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_d(const void* a, const void* b) {
    double da = *(const double*)a, db = *(const double*)b;
    return (da < db) ? -1 : (da > db);
}

int main(void) {
    printf("=== Competitor Baseline: Firedancer (pinned 1cd3b41c, linux_clang_haswell AVX2) ===\n");

    // ------------------------------------------------------------------------
    // 1. Firedancer `fd_reedsol` 32+32 Encode (1024B shreds, 1 core)
    // ------------------------------------------------------------------------
    {
        static uint8_t data[32][1024] __attribute__((aligned(64)));
        static uint8_t parity[32][1024] __attribute__((aligned(64)));
        for (int i = 0; i < 32; ++i)
            for (int j = 0; j < 1024; ++j)
                data[i][j] = (uint8_t)((i * 37 + j * 13) & 0xFF);

        uint8_t rs_mem[FD_REEDSOL_FOOTPRINT] __attribute__((aligned(FD_REEDSOL_ALIGN)));

        // Warmup
        for (int w = 0; w < 200; ++w) {
            fd_reedsol_t* rs = fd_reedsol_encode_init(rs_mem, 1024);
            for (int i = 0; i < 32; ++i) fd_reedsol_encode_add_data_shred(rs, data[i]);
            for (int i = 0; i < 32; ++i) fd_reedsol_encode_add_parity_shred(rs, parity[i]);
            fd_reedsol_encode_fini(rs);
        }

        double samples[11];
        const int ITERS = 4000;
        for (int t = 0; t < 11; ++t) {
            uint64_t t0 = now_ns();
            for (int k = 0; k < ITERS; ++k) {
                fd_reedsol_t* rs = fd_reedsol_encode_init(rs_mem, 1024);
                for (int i = 0; i < 32; ++i) fd_reedsol_encode_add_data_shred(rs, data[i]);
                for (int i = 0; i < 32; ++i) fd_reedsol_encode_add_parity_shred(rs, parity[i]);
                fd_reedsol_encode_fini(rs);
            }
            uint64_t dt = now_ns() - t0;
            samples[t] = (double)dt / (double)(ITERS * 64); // ns per shred (32 data + 32 parity)
        }
        qsort(samples, 11, sizeof(double), cmp_d);
        double ns_shred = samples[5];
        double shreds_s = 1e9 / ns_shred;
        printf("Firedancer fd_reedsol Encode 32+32 (1C) | %7.2f ns/shred | %7.2f M shreds/s | %.2f GB/s\n",
               ns_shred, shreds_s / 1e6, (shreds_s * 512.0) / 1e9);

        // --------------------------------------------------------------------
        // 2. Firedancer `fd_reedsol` 32+32 Recover 16 lost data shreds (1 core)
        // --------------------------------------------------------------------
        static uint8_t rec_data[32][1024] __attribute__((aligned(64)));
        static uint8_t rec_par[32][1024] __attribute__((aligned(64)));
        memcpy(rec_data, data, sizeof(data));
        memcpy(rec_par, parity, sizeof(parity));

        double rsamples[11];
        const int RITERS = 1500;
        for (int t = 0; t < 11; ++t) {
            uint64_t t0 = now_ns();
            for (int k = 0; k < RITERS; ++k) {
                fd_reedsol_t* rs = fd_reedsol_recover_init(rs_mem, 1024);
                for (int i = 0; i < 32; ++i) {
                    if (i < 16) fd_reedsol_recover_add_erased_shred(rs, 1, rec_data[i]);
                    else        fd_reedsol_recover_add_rcvd_shred(rs, 1, rec_data[i]);
                }
                for (int i = 0; i < 32; ++i) {
                    if (i < 16) fd_reedsol_recover_add_rcvd_shred(rs, 0, rec_par[i]);
                    else        fd_reedsol_recover_add_erased_shred(rs, 0, rec_par[i]);
                }
                int err = fd_reedsol_recover_fini(rs);
                if (err != FD_REEDSOL_SUCCESS) { fprintf(stderr, "recover err %d\n", err); return 1; }
            }
            uint64_t dt = now_ns() - t0;
            rsamples[t] = (double)dt / (double)(RITERS * 16); // ns per recovered shred
        }
        qsort(rsamples, 11, sizeof(double), cmp_d);
        double rns = rsamples[5];
        printf("Firedancer fd_reedsol Recover 16-lost   | %7.2f ns/shred | %7.2f k shreds/s\n",
               rns, 1e6 / rns);
    }

    // ------------------------------------------------------------------------
    // 3. Firedancer `fd_sha256_hash` (64B PoH/Merkle & 1024B shred, 1 core)
    // ------------------------------------------------------------------------
    {
        uint8_t buf[1024];
        memset(buf, 0xA5, sizeof(buf));
        uint8_t out[32];
        double s64[11];
        const int N = 200000;
        for (int t = 0; t < 11; ++t) {
            uint64_t t0 = now_ns();
            for (int i = 0; i < N; ++i) {
                fd_sha256_hash(buf, 64, out);
                buf[0] ^= out[0];
            }
            s64[t] = (double)(now_ns() - t0) / (double)N;
        }
        qsort(s64, 11, sizeof(double), cmp_d);
        printf("Firedancer fd_sha256_hash 64B (1C)      | %7.2f ns/hash  | %7.2f M hashes/s\n",
               s64[5], 1e3 / s64[5]);
    }

    // ------------------------------------------------------------------------
    // 4. Firedancer `fd_ed25519_verify` & `fd_ed25519_verify_batch8` (1 core)
    // ------------------------------------------------------------------------
    {
        fd_sha512_t sha[8];
        for (int i = 0; i < 8; ++i) fd_sha512_new(&sha[i]);

        uint8_t priv[8][32], pub[8][32], sig[8][64], msg[8][128];
        const uint8_t* msgs[8];
        uint64_t msg_szs[8];
        const uint8_t* sigs[8];
        const uint8_t* pubs[8];
        fd_sha512_t* shas[8];
        for (int i = 0; i < 8; ++i) {
            memset(priv[i], (uint8_t)(i + 1), 32);
            memset(msg[i], (uint8_t)(0x40 + i), 128);
            fd_ed25519_public_from_private(pub[i], priv[i], &sha[i]);
            fd_ed25519_sign(sig[i], msg[i], 128, pub[i], priv[i], &sha[i]);
            msgs[i] = msg[i];
            msg_szs[i] = 128;
            sigs[i] = sig[i];
            pubs[i] = pub[i];
            shas[i] = &sha[i];
        }

        double sv[11];
        const int NV = 2000;
        for (int t = 0; t < 11; ++t) {
            uint64_t t0 = now_ns();
            for (int i = 0; i < NV; ++i) {
                int r = fd_ed25519_verify(msg[0], 128, sig[0], pub[0], &sha[0]);
                if (r != FD_ED25519_SUCCESS) return 2;
            }
            sv[t] = (double)(now_ns() - t0) / (double)NV;
        }
        qsort(sv, 11, sizeof(double), cmp_d);
        printf("Firedancer fd_ed25519_verify 1x (1C)    | %7.2f us/sig   | %7.2f k sigs/s\n",
               sv[5] / 1e3, 1e6 / sv[5]);

        int results[8];
        double sb[11];
        const int NB = 400;
        for (int t = 0; t < 11; ++t) {
            uint64_t t0 = now_ns();
            for (int i = 0; i < NB; ++i) {
                fd_ed25519_verify_batch8(msgs, msg_szs, sigs, pubs, shas, 8, results);
            }
            sb[t] = (double)(now_ns() - t0) / (double)(NB * 8);
        }
        qsort(sb, 11, sizeof(double), cmp_d);
        printf("Firedancer fd_ed25519_verify_batch8 (1C)| %7.2f us/sig   | %7.2f k sigs/s\n",
               sb[5] / 1e3, 1e6 / sb[5]);
    }

    return 0;
}
