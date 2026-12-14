// ============================================================================
// hardware/simulation/tb_solana_hw.cpp — Verilator Cycle-Accurate RTL Cosim
// ============================================================================
// Drives our real synthesized SystemVerilog RTL modules:
//   1. `Vgf256_fft_butterfly_16b` (128-bit GF(2^8) Reed-Solomon FFT butterfly)
//   2. `Vsha256_poh_core`         (64-cycle FIPS 180-4 SHA-256 PoH core)
// and verifies 100% BIT-EXACT equivalence against our C++23 golden software
// models (`solana::shred::gf256_mul` and `solana::crypto::Sha256`)!
// ============================================================================

#include "Vgf256_fft_butterfly_16b.h"
#include "Vsha256_poh_core.h"
#include "cryptography/sha256.hpp"
#include "shred/reed_solomon.hpp"
#include "test_macros.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>

namespace {

std::uint64_t rng64(std::uint64_t& s) noexcept {
    s ^= s << 13; s ^= s >> 7; s ^= s << 17;
    return s;
}

void verify_gf256_rtl() {
    Vgf256_fft_butterfly_16b dut;
    auto tick = [&]() { dut.clk = 0; dut.eval(); dut.clk = 1; dut.eval(); };

    dut.rst_n = 0; dut.valid_in = 0;
    tick(); tick();
    dut.rst_n = 1;

    std::uint64_t rng = 0x9988776655443322ULL;
    for (int trial = 0; trial < 1000; ++trial) {
        std::uint8_t a_bytes[16], b_bytes[16];
        for (int i = 0; i < 16; ++i) {
            a_bytes[i] = static_cast<std::uint8_t>(rng64(rng));
            b_bytes[i] = static_cast<std::uint8_t>(rng64(rng));
        }
        std::uint8_t w = static_cast<std::uint8_t>(rng64(rng));
        bool inv = (trial & 1) != 0;

        dut.valid_in  = 1;
        dut.inv_mode  = inv ? 1 : 0;
        dut.twiddle_w = w;
        std::memcpy(dut.a_in.data(), a_bytes, 16);
        std::memcpy(dut.b_in.data(), b_bytes, 16);
        tick();
        CHECK(dut.valid_out == 1);

        std::uint8_t rtl_a[16], rtl_b[16];
        std::memcpy(rtl_a, dut.a_out.data(), 16);
        std::memcpy(rtl_b, dut.b_out.data(), 16);

        for (int i = 0; i < 16; ++i) {
            std::uint8_t exp_a = 0, exp_b = 0;
            if (!inv) {
                exp_a = a_bytes[i] ^ solana::shred::gf256_mul(b_bytes[i], w);
                exp_b = exp_a ^ b_bytes[i];
            } else {
                exp_b = a_bytes[i] ^ b_bytes[i];
                exp_a = a_bytes[i] ^ solana::shred::gf256_mul(exp_b, w);
            }
            CHECK(rtl_a[i] == exp_a);
            CHECK(rtl_b[i] == exp_b);
        }
    }
    std::printf("[VERILATOR PASS] gf256_fft_butterfly_16b RTL: 1000/1000 128-bit fwd+inv butterflies BIT-EXACT (16B/cycle!)\n");
}

void verify_sha256_rtl() {
    Vsha256_poh_core dut;
    auto tick = [&]() { dut.clk = 0; dut.eval(); dut.clk = 1; dut.eval(); };

    dut.rst_n = 0; dut.start = 0;
    tick(); tick();
    dut.rst_n = 1;

    std::uint64_t rng = 0x123456789ABCDEF0ULL;
    for (int trial = 0; trial < 20; ++trial) {
        // Test 32-byte PoH message (padded into 64-byte FIPS 180-4 single block!)
        std::uint8_t msg[32];
        for (int i = 0; i < 32; ++i) msg[i] = static_cast<std::uint8_t>(rng64(rng));
        solana::Hash sw = solana::crypto::Sha256::hash(msg, 32);

        std::uint8_t blk[64]{};
        std::memcpy(blk, msg, 32);
        blk[32] = 0x80;
        blk[62] = 0x01; // 256 bits = 0x0100 big-endian!
        blk[63] = 0x00;

        // Load into Verilator VlWide<16> (big-endian word 0 at MSBs [15])
        for (int w = 0; w < 16; ++w) {
            std::uint32_t word = (static_cast<std::uint32_t>(blk[w * 4 + 0]) << 24) |
                                 (static_cast<std::uint32_t>(blk[w * 4 + 1]) << 16) |
                                 (static_cast<std::uint32_t>(blk[w * 4 + 2]) << 8)  |
                                 (static_cast<std::uint32_t>(blk[w * 4 + 3]));
            dut.block_in[15 - w] = word;
        }

        dut.start = 1;
        tick();
        dut.start = 0;

        int cycles = 0;
        while (!dut.done && cycles < 100) {
            tick();
            ++cycles;
        }
        CHECK(dut.done == 1 && cycles == 64);

        // Extract 32-byte big-endian digest from VlWide<8>
        std::uint8_t rtl_hash[32];
        for (int w = 0; w < 8; ++w) {
            std::uint32_t word = dut.digest_out[7 - w];
            rtl_hash[w * 4 + 0] = static_cast<std::uint8_t>(word >> 24);
            rtl_hash[w * 4 + 1] = static_cast<std::uint8_t>(word >> 16);
            rtl_hash[w * 4 + 2] = static_cast<std::uint8_t>(word >> 8);
            rtl_hash[w * 4 + 3] = static_cast<std::uint8_t>(word & 0xFF);
        }
        CHECK(std::memcmp(rtl_hash, sw.data(), 32) == 0);
    }
    std::printf("[VERILATOR PASS] sha256_poh_core RTL: 20/20 32-byte PoH blocks BIT-EXACT in 64 cycles/block!\n");
}

} // namespace

int main() {
    verify_gf256_rtl();
    verify_sha256_rtl();
    std::printf("ALL SystemVerilog RTL Verilator Cosimulation tests PASSED!\n");
    return 0;
}
