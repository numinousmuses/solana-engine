// ============================================================================
// conformance/fd_c_shim.c — C99 ABI Shim for Firedancer Ballet & Reed-Solomon
// ============================================================================
// Firedancer's headers (e.g., fd_reedsol.h) use C99 implicit `void*` -> `uchar*`
// conversions that are illegal in strict C++23. Compiling this 45-line C99 shim
// with `clang -std=c17` exposes a clean `extern "C"` ABI to `diff_firedancer.cpp`.
// ============================================================================

#include <stddef.h>
#include <stdint.h>

#include "ballet/ed25519/fd_ed25519.h"
#include "ballet/reedsol/fd_reedsol.h"
#include "ballet/sha256/fd_sha256.h"
#include "ballet/sha512/fd_sha512.h"

void fd_shim_sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    fd_sha256_hash(data, len, out);
}

void fd_shim_ed25519_pubkey(uint8_t pub[32], const uint8_t priv[32]) {
    fd_sha512_t sha;
    fd_sha512_new(&sha);
    fd_ed25519_public_from_private(pub, priv, &sha);
}

void fd_shim_ed25519_sign(uint8_t sig[64], const uint8_t* msg, size_t mlen,
                          const uint8_t pub[32], const uint8_t priv[32]) {
    fd_sha512_t sha;
    fd_sha512_new(&sha);
    fd_ed25519_sign(sig, msg, mlen, pub, priv, &sha);
}

int fd_shim_ed25519_verify(const uint8_t* msg, size_t mlen,
                           const uint8_t sig[64], const uint8_t pub[32]) {
    fd_sha512_t sha;
    fd_sha512_new(&sha);
    return fd_ed25519_verify(msg, mlen, sig, pub, &sha) == FD_ED25519_SUCCESS ? 1 : 0;
}

void fd_shim_rs_encode_32_32(const uint8_t* const data[32], uint8_t* parity[32], size_t shred_sz) {
    _Alignas(FD_REEDSOL_ALIGN) uint8_t mem[FD_REEDSOL_FOOTPRINT];
    fd_reedsol_t* rs = fd_reedsol_encode_init(mem, shred_sz);
    for (int i = 0; i < 32; ++i) fd_reedsol_encode_add_data_shred(rs, data[i]);
    for (int i = 0; i < 32; ++i) fd_reedsol_encode_add_parity_shred(rs, parity[i]);
    fd_reedsol_encode_fini(rs);
}

int fd_shim_rs_recover_32_32(uint8_t* data[32], uint8_t* parity[32],
                             const uint8_t data_present[32], const uint8_t par_present[32],
                             size_t shred_sz) {
    _Alignas(FD_REEDSOL_ALIGN) uint8_t mem[FD_REEDSOL_FOOTPRINT];
    fd_reedsol_t* rs = fd_reedsol_recover_init(mem, shred_sz);
    for (int i = 0; i < 32; ++i) {
        if (data_present[i]) fd_reedsol_recover_add_rcvd_shred(rs, 1, data[i]);
        else                 fd_reedsol_recover_add_erased_shred(rs, 1, data[i]);
    }
    for (int i = 0; i < 32; ++i) {
        if (par_present[i]) fd_reedsol_recover_add_rcvd_shred(rs, 0, parity[i]);
        else                fd_reedsol_recover_add_erased_shred(rs, 0, parity[i]);
    }
    return fd_reedsol_recover_fini(rs) == FD_REEDSOL_SUCCESS ? 1 : 0;
}
