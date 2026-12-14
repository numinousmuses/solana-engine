// ============================================================================
// common/test_common.cpp — Verification Suite for Common Primitives & Crypto
// ============================================================================
// Tests:
//   1. NIST FIPS 180-4 SHA-256 vectors + sha256_32 / sha256_64 / 4x parity
//   2. PoH hash chain 1x vs 4x equivalence
//   3. Official RFC 8032 §7.1 Ed25519 test vectors (TV1, TV2, TV3)
//   4. Ed25519 batch verification (valid batches + single-bit corruption rejection)
//   5. Canonical compact-u16 edge cases & non-canonical rejection
//   6. Solana Transaction serialization / deserialization / zero-copy TransactionView
//   7. Lock-free SPSC & MPMC ring multi-threaded linearization stress test
//   8. SeqLock concurrent read/write consistency test
// ============================================================================

#include "concurrency/rings.hpp"
#include "cryptography/ed25519.hpp"
#include "cryptography/sha256.hpp"
#include "memory/arena.hpp"
#include "primitives/types.hpp"
#include "protocol/transaction.hpp"
#include "test_macros.hpp"

#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#undef assert
#define assert CHECK

using namespace solana;

namespace {

std::vector<std::uint8_t> from_hex(std::string_view hex) {
    auto val = [](char c) -> std::uint8_t {
        if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
        std::abort();
    };
    assert(hex.size() % 2 == 0);
    std::vector<std::uint8_t> out(hex.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>((val(hex[2 * i]) << 4) | val(hex[2 * i + 1]));
    }
    return out;
}

void test_sha256_and_poh() {
    // NIST FIPS 180-4 vector 1: ""
    {
        Hash h = crypto::Sha256::hash(nullptr, 0);
        assert(h.to_hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
    // NIST FIPS 180-4 vector 2: "abc"
    {
        const std::uint8_t msg[3] = {'a', 'b', 'c'};
        Hash h = crypto::Sha256::hash(msg, 3);
        assert(h.to_hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
    // NIST vector 3: 56-byte multi-block boundary
    {
        std::string_view s = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        Hash h = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
        assert(h.to_hex() == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }

    // Fast path parity: sha256_32 vs general Sha256
    Hash in0 = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("seed0"), 5);
    Hash ref = crypto::Sha256::hash(in0.data(), 32);
    Hash fast;
    crypto::sha256_32(in0.data(), fast.data());
    assert(ref == fast);

    // Fast path parity: sha256_64 vs general Sha256
    Hash in1 = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("seed1"), 5);
    crypto::Sha256 ctx;
    ctx.update(in0.data(), 32);
    ctx.update(in1.data(), 32);
    Hash ref64 = ctx.finalize();
    Hash fast64;
    crypto::sha256_64(in0.data(), in1.data(), fast64.data());
    assert(ref64 == fast64);

    // 4-way interleaved PoH parity vs sequential PoH
    Hash h4[4];
    for (int i = 0; i < 4; ++i) {
        std::uint8_t tag = static_cast<std::uint8_t>(i + 10);
        h4[i] = crypto::Sha256::hash(&tag, 1);
    }
    Hash expected[4];
    for (int i = 0; i < 4; ++i) {
        expected[i] = crypto::poh_hash_chain(h4[i], 100);
        // Also check against 100 calls to general Sha256
        Hash slow = h4[i];
        for (int k = 0; k < 100; ++k) slow = crypto::Sha256::hash(slow.data(), 32);
        assert(expected[i] == slow);
    }
    crypto::poh_hash_chain_x4(h4, 100);
    for (int i = 0; i < 4; ++i) assert(h4[i] == expected[i]);

    // 4-way Merkle 20B node parity
    std::uint8_t left_buf[4][20], right_buf[4][20], out_buf[4][20];
    const std::uint8_t* lptrs[4];
    const std::uint8_t* rptrs[4];
    std::uint8_t*       optrs[4];
    for (int i = 0; i < 4; ++i) {
        for (int j = 0; j < 20; ++j) {
            left_buf[i][j]  = static_cast<std::uint8_t>(i * 31 + j);
            right_buf[i][j] = static_cast<std::uint8_t>(i * 17 + j + 5);
        }
        lptrs[i] = left_buf[i];
        rptrs[i] = right_buf[i];
        optrs[i] = out_buf[i];
    }
    crypto::sha256_merkle_node_20_x4(lptrs, rptrs, optrs);
    for (int i = 0; i < 4; ++i) {
        std::uint8_t ref20[20];
        crypto::sha256_merkle_node_20(left_buf[i], right_buf[i], ref20);
        assert(std::memcmp(ref20, out_buf[i], 20) == 0);
        // Also verify against streaming SHA256(0x01 || left || right)
        crypto::Sha256 sc;
        std::uint8_t prefix = 0x01;
        sc.update(&prefix, 1);
        sc.update(left_buf[i], 20);
        sc.update(right_buf[i], 20);
        Hash full = sc.finalize();
        assert(std::memcmp(full.data(), out_buf[i], 20) == 0);
    }
    std::printf("[PASS] test_sha256_and_poh\n");
}

void test_ed25519_rfc8032() {
    // Official RFC 8032 Section 7.1 TEST 1 (empty message)
    {
        auto sk = from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        auto pk_exp = from_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        auto sig_exp = from_hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

        std::array<std::uint8_t, 32> seed{};
        std::memcpy(seed.data(), sk.data(), 32);
        auto kp = crypto::ed25519_keypair_from_seed(seed);
        assert(std::memcmp(kp.pubkey.data(), pk_exp.data(), 32) == 0);

        auto sig = crypto::ed25519_sign(kp, {});
        assert(std::memcmp(sig.data(), sig_exp.data(), 64) == 0);
        assert(crypto::ed25519_verify(kp.pubkey, {}, sig));

        // Flip 1 bit -> MUST fail
        Signature bad = sig;
        bad.bytes[0] ^= 0x01;
        assert(!crypto::ed25519_verify(kp.pubkey, {}, bad));
    }

    // Official RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
    {
        auto sk = from_hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        auto pk_exp = from_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        auto sig_exp = from_hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        std::array<std::uint8_t, 32> seed{};
        std::memcpy(seed.data(), sk.data(), 32);
        auto kp = crypto::ed25519_keypair_from_seed(seed);
        assert(std::memcmp(kp.pubkey.data(), pk_exp.data(), 32) == 0);

        const std::uint8_t msg[1] = {0x72};
        auto sig = crypto::ed25519_sign(kp, msg);
        assert(std::memcmp(sig.data(), sig_exp.data(), 64) == 0);
        assert(crypto::ed25519_verify(kp.pubkey, msg, sig));
    }

    // Official RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
    {
        auto sk = from_hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        auto pk_exp = from_hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        auto sig_exp = from_hex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
        std::array<std::uint8_t, 32> seed{};
        std::memcpy(seed.data(), sk.data(), 32);
        auto kp = crypto::ed25519_keypair_from_seed(seed);
        assert(std::memcmp(kp.pubkey.data(), pk_exp.data(), 32) == 0);

        const std::uint8_t msg[2] = {0xaf, 0x82};
        auto sig = crypto::ed25519_sign(kp, msg);
        assert(std::memcmp(sig.data(), sig_exp.data(), 64) == 0);
        assert(crypto::ed25519_verify(kp.pubkey, msg, sig));
    }

    // Batch verification test (16 signatures: valid, then corrupt 1)
    {
        constexpr std::size_t N = 16;
        std::vector<crypto::Keypair> kps(N);
        std::vector<std::array<std::uint8_t, 40>> msgs(N);
        std::vector<Signature> sigs(N);
        std::vector<crypto::BatchVerifyItem> items(N);

        for (std::size_t i = 0; i < N; ++i) {
            std::array<std::uint8_t, 32> seed{};
            seed[0] = static_cast<std::uint8_t>(i + 1);
            seed[31] = static_cast<std::uint8_t>(0xA5 ^ i);
            kps[i] = crypto::ed25519_keypair_from_seed(seed);
            for (std::size_t j = 0; j < msgs[i].size(); ++j) {
                msgs[i][j] = static_cast<std::uint8_t>((i * 13 + j * 7) & 0xFF);
            }
            sigs[i] = crypto::ed25519_sign(kps[i], msgs[i]);
            items[i] = {&kps[i].pubkey, msgs[i].data(), msgs[i].size(), &sigs[i]};
        }
        assert(crypto::ed25519_verify_batch(items));

        // Corrupt a single bit in signature #9 -> batch MUST reject!
        sigs[9].bytes[33] ^= 0x04;
        assert(!crypto::ed25519_verify_batch(items));
    }
    std::printf("[PASS] test_ed25519_rfc8032 (TV1/TV2/TV3 + batch verify)\n");
}

void test_compact_u16_and_transaction() {
    // Roundtrip all 65536 values of compact-u16
    for (std::uint32_t v = 0; v <= 65535; ++v) {
        std::uint8_t buf[3];
        std::size_t n = CompactU16::encode(static_cast<std::uint16_t>(v), buf);
        std::size_t off = 0;
        auto dec = CompactU16::decode({buf, n}, off);
        assert(dec.has_value() && *dec == v && off == n);
    }
    // Reject non-canonical encodings
    {
        const std::uint8_t bad1[2] = {0x80, 0x00}; // 0 encoded in 2 bytes
        std::size_t off = 0;
        assert(!CompactU16::decode(bad1, off).has_value());

        const std::uint8_t bad2[3] = {0x80, 0x80, 0x04}; // overflows uint16_t
        off = 0;
        assert(!CompactU16::decode(bad2, off).has_value());
    }

    // Build, sign, serialize, deserialize, and zero-copy parse a Transaction
    std::array<std::uint8_t, 32> seed{1, 2, 3, 4};
    auto kp = crypto::ed25519_keypair_from_seed(seed);

    proto::Transaction tx;
    tx.header = {1, 0, 1};
    tx.account_keys = {kp.pubkey, Pubkey::from_u64(42), programs::SYSTEM_PROGRAM};
    tx.recent_blockhash = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("bh"), 2);
    proto::CompiledInstruction ix;
    ix.program_id_index = 2;
    ix.accounts = {0, 1};
    ix.data.resize(12, 0);
    store_le32(ix.data.data(), 2); // SystemInstruction::Transfer = 2
    store_le64(ix.data.data() + 4, 1'000'000ULL);
    tx.instructions.push_back(ix);
    const crypto::Keypair* signers[1] = {&kp};
    tx.sign(signers);

    auto wire = tx.serialize();
    auto parsed = proto::Transaction::deserialize(wire);
    assert(parsed.has_value());
    assert(parsed->signatures[0] == tx.signatures[0]);
    assert(parsed->account_keys == tx.account_keys);
    assert(parsed->is_signer(0) && parsed->is_writable(0));
    assert(!parsed->is_signer(1) && parsed->is_writable(1));
    assert(!parsed->is_signer(2) && !parsed->is_writable(2));

    auto view = proto::TransactionView::parse(wire);
    assert(view.has_value());
    assert(view->num_signatures == 1);
    assert(view->num_account_keys == 3);
    assert(crypto::ed25519_verify(view->account_keys[0],
                                  {view->message_ptr, view->message_len},
                                  view->signatures[0]));

    // Trailing garbage byte MUST be rejected
    wire.push_back(0xFF);
    assert(!proto::Transaction::deserialize(wire).has_value());
    assert(!proto::TransactionView::parse(wire).has_value());
    std::printf("[PASS] test_compact_u16_and_transaction\n");
}

void test_rings_and_seqlock() {
    // SPSC linearization test across 2 threads (200,000 items)
    {
        conc::SpscRing<std::uint64_t, 1024> ring;
        constexpr std::uint64_t N = 200'000;
        std::thread prod([&] {
            for (std::uint64_t i = 0; i < N; ++i) {
                while (!ring.try_push(i)) conc::cpu_relax();
            }
        });
        std::thread cons([&] {
            for (std::uint64_t i = 0; i < N; ++i) {
                std::uint64_t v = 0;
                while (!ring.try_pop(v)) conc::cpu_relax();
                assert(v == i);
            }
        });
        prod.join();
        cons.join();
    }

    // MPMC multi-producer multi-consumer sum preservation test
    {
        conc::MpmcRing<std::uint64_t, 1024> ring;
        constexpr std::uint64_t PER_PROD = 50'000;
        constexpr int PRODS = 4, CONS = 4;
        std::atomic<std::uint64_t> popped{0};
        std::atomic<std::uint64_t> sum{0};

        std::vector<std::thread> threads;
        for (int p = 0; p < PRODS; ++p) {
            threads.emplace_back([&, p] {
                for (std::uint64_t i = 1; i <= PER_PROD; ++i) {
                    std::uint64_t val = static_cast<std::uint64_t>(p) * PER_PROD + i;
                    while (!ring.try_push(val)) conc::cpu_relax();
                }
            });
        }
        for (int c = 0; c < CONS; ++c) {
            threads.emplace_back([&] {
                std::uint64_t local_sum = 0;
                while (popped.load(std::memory_order_relaxed) < PRODS * PER_PROD) {
                    std::uint64_t v = 0;
                    if (ring.try_pop(v)) {
                        local_sum += v;
                        popped.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        conc::cpu_relax();
                    }
                }
                sum.fetch_add(local_sum, std::memory_order_relaxed);
            });
        }
        for (auto& t : threads) t.join();
        const std::uint64_t total = PRODS * PER_PROD;
        assert(sum.load() == total * (total + 1) / 2);
    }

    // SeqLock torn-read check
    {
        struct Pair { std::uint64_t a, b; };
        conc::SeqLock<Pair> sl({0, 0});
        std::atomic<bool> done{false};
        std::thread writer([&] {
            for (std::uint64_t i = 1; i <= 100'000; ++i) {
                sl.write({i, i ^ 0xDEADBEEFULL});
            }
            done.store(true, std::memory_order_release);
        });
        std::thread reader([&] {
            while (!done.load(std::memory_order_acquire)) {
                Pair p = sl.read();
                assert(p.b == (p.a ^ 0xDEADBEEFULL));
            }
        });
        writer.join();
        reader.join();
    }

    // BumpArena & SlabPool sanity
    {
        mem::BumpArena arena(64 * 1024);
        auto* a = arena.alloc_array<std::uint64_t>(100);
        assert(a != nullptr);
        std::size_t m = arena.mark();
        auto* b = arena.alloc_array<std::uint64_t>(100);
        assert(b != nullptr);
        arena.rewind(m);
        assert(arena.used() == m);
        arena.reset();
        assert(arena.used() == 0);

        mem::SlabPool<Pubkey> pool(128);
        auto i0 = pool.alloc_index();
        auto i1 = pool.alloc_index();
        pool.free_index(i0);
        auto i2 = pool.alloc_index();
        assert(i2 == i0 && i1 != i0 && pool.live_count() == 2);
    }
    std::printf("[PASS] test_rings_and_seqlock\n");
}

} // namespace

int main() {
    test_sha256_and_poh();
    test_ed25519_rfc8032();
    test_compact_u16_and_transaction();
    test_rings_and_seqlock();
    std::printf("ALL common tests PASSED!\n");
    return 0;
}
