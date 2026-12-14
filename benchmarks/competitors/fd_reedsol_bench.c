// Standalone local benchmark compiling Firedancer's REAL C NEON `fd_reedsol_private_encode_32`
// from pinned `baselines/firedancer` (commit 1cd3b41c) on the exact same Apple M5 Pro!
#include <arm_neon.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef unsigned char  uchar;
typedef unsigned short ushort;
typedef unsigned int   uint;
typedef unsigned long  ulong;

#define FD_PROTOTYPES_BEGIN
#define FD_PROTOTYPES_END
#define FD_FN_UNSANITIZED
#define FD_FN_CONST
#define FD_FN_PURE
#define FD_LIKELY(x)   __builtin_expect(!!(x), 1)
#define FD_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define FALLTHRU       __attribute__((fallthrough));
#define FD_CONCAT2(a,b) a##b
#define FD_CONCAT3(a,b,c) a##b##c
#define FD_CONCAT4(a,b,c,d) a##b##c##d
#define HEADER_fd_src_ballet_reedsol_fd_reedsol_private_h 1
#define FD_REEDSOL_ARITH_IMPL 4

static inline ulong fd_ulong_min(ulong a, ulong b) { return a < b ? a : b; }
static inline ulong fd_ulong_if(int c, ulong a, ulong b) { return c ? a : b; }

// Include Firedancer's REAL NEON arithmetic, FFT, PPT, and encode_32 headers/source!
#include "../../baselines/firedancer/src/ballet/reedsol/fd_reedsol_arith_neon.h"
#include "../../baselines/firedancer/src/ballet/reedsol/fd_reedsol_fft.h"
#include "../../baselines/firedancer/src/ballet/reedsol/fd_reedsol_ppt.h"
#include "../../baselines/firedancer/src/ballet/reedsol/fd_reedsol_encode_32.c"

uchar const fd_reedsol_arith_consts_neon_mul[8192] __attribute__((aligned(128))) = {
#embed "../../baselines/firedancer/src/ballet/reedsol/constants/neon_constants.bin"
};

static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static int cmp_double(const void* a, const void* b) {
    double da = *(const double*)a, db = *(const double*)b;
    return (da > db) - (da < db);
}

int main(void) {

    const ulong D = 32, P = 32, LEN = 1024;
    uchar data_buf[32][1024] __attribute__((aligned(64)));
    uchar parity_buf[32][1024] __attribute__((aligned(64)));
    const uchar* dptrs[32];
    uchar* pptrs[32];
    memset(data_buf, 0x5A, sizeof(data_buf));
    memset(parity_buf, 0, sizeof(parity_buf));
    for (ulong i = 0; i < D; ++i) dptrs[i] = data_buf[i];
    for (ulong i = 0; i < P; ++i) pptrs[i] = parity_buf[i];

    // Warmup
    for (int w = 0; w < 500; ++w) {
        fd_reedsol_private_encode_32(LEN, dptrs, D, pptrs, P);
    }

    const int SETS = 500;
    double samples[11];
    for (int t = 0; t < 11; ++t) {
        double t0 = now_ns();
        for (int s = 0; s < SETS; ++s) {
            fd_reedsol_private_encode_32(LEN, dptrs, D, pptrs, P);
        }
        double t1 = now_ns();
        samples[t] = t1 - t0;
    }
    qsort(samples, 11, sizeof(double), cmp_double);
    double med_ns = samples[5];
    double ns_per_shred = med_ns / (double)(SETS * (D + P));
    double shreds_per_sec = (double)(SETS * (D + P)) * 1e9 / med_ns;
    double payload_gbps = (double)(SETS * D * LEN) / med_ns;
    printf("Firedancer fd_reedsol 32+32 Encode [NEON, 1C] | %8.2f ns/shred | %.3f GB/s | %.0f shreds/s (n=11, chk=%u)\n",
           ns_per_shred, payload_gbps, shreds_per_sec, (unsigned)parity_buf[0][0]);
    return 0;
}
