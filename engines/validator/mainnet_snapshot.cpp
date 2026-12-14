// ============================================================================
// engines/validator/mainnet_snapshot.cpp — Mainnet .tar.zst + AppendVec Codec
// ============================================================================

#include "mainnet_snapshot.hpp"
#include "cryptography/sha256.hpp"

#include <cstdio>
#include <cstring>

#if __has_include(<zstd.h>)
#define SOLANA_HAS_ZSTD 1
#include <zstd.h>
#else
#define SOLANA_HAS_ZSTD 0
#endif

namespace solana::mainnet {

namespace {

// Standard POSIX ustar 512-byte tar header writer
void tar_append_file(std::vector<std::uint8_t>& tar,
                     const std::string& name,
                     std::span<const std::uint8_t> content) {
    std::uint8_t hdr[512]{};
    const std::size_t nlen = std::min<std::size_t>(name.size(), 99);
    std::memcpy(hdr + 0, name.data(), nlen);
    std::snprintf(reinterpret_cast<char*>(hdr + 100), 8, "%07o", 0644);
    std::snprintf(reinterpret_cast<char*>(hdr + 108), 8, "%07o", 0);
    std::snprintf(reinterpret_cast<char*>(hdr + 116), 8, "%07o", 0);
    std::snprintf(reinterpret_cast<char*>(hdr + 124), 12, "%011llo",
                  static_cast<unsigned long long>(content.size()));
    std::snprintf(reinterpret_cast<char*>(hdr + 136), 12, "%011llo", 0ULL);
    std::memset(hdr + 148, ' ', 8); // Checksum placeholder
    hdr[156] = '0';                 // Regular file
    std::memcpy(hdr + 257, "ustar", 6);
    hdr[263] = '0';
    hdr[264] = '0';

    std::uint32_t csum = 0;
    for (int i = 0; i < 512; ++i) csum += hdr[i];
    std::snprintf(reinterpret_cast<char*>(hdr + 148), 7, "%06o", csum);
    hdr[154] = '\0';
    hdr[155] = ' ';

    tar.insert(tar.end(), hdr, hdr + 512);
    tar.insert(tar.end(), content.begin(), content.end());
    const std::size_t pad = (512 - (content.size() & 511U)) & 511U;
    if (pad > 0) tar.insert(tar.end(), pad, 0);
}

std::uint64_t parse_octal(const std::uint8_t* p, std::size_t len) noexcept {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < len; ++i) {
        if (p[i] == 0 || p[i] == ' ') {
            if (v != 0) break;
            continue;
        }
        if (p[i] < '0' || p[i] > '7') break;
        v = (v << 3) | static_cast<std::uint64_t>(p[i] - '0');
    }
    return v;
}

// Agave AppendVec StoredMeta (48) + AccountMeta (56 padded) + Hash (32) = 136 bytes!
constexpr std::size_t kAppendVecHeaderSize = 136;

void append_vec_push(std::vector<std::uint8_t>& av,
                     const Pubkey& pk,
                     const accounts::AccountView& acc) {
    const std::size_t base = av.size();
    const std::size_t dlen = acc.data.size();
    const std::size_t padded = (kAppendVecHeaderSize + dlen + 7U) & ~std::size_t(7U);
    av.resize(base + padded, 0);
    std::uint8_t* p = av.data() + base;

    // StoredMeta (48B)
    store_le64(p + 0, 0);               // write_version_obsolete
    store_le64(p + 8, dlen);            // data_len
    std::memcpy(p + 16, pk.data(), 32); // pubkey

    // AccountMeta (56B aligned)
    store_le64(p + 48, acc.lamports);
    store_le64(p + 56, acc.rent_epoch);
    std::memcpy(p + 64, acc.owner.data(), 32);
    p[96] = acc.executable ? 1 : 0;
    // p[97..103] = 0 padding

    // AccountHash (32B at offset 104)
    Hash ah = crypto::Sha256::hash(pk.data(), 32);
    std::memcpy(p + 104, ah.data(), 32);

    // Account data at offset 136
    if (dlen > 0) std::memcpy(p + 136, acc.data.data(), dlen);
}

} // namespace

std::vector<std::uint8_t>
create_mainnet_tar_zst_snapshot(const accounts::AccountsDb& db,
                                ForkId fork_id,
                                Slot slot,
                                const Hash& bank_hash,
                                const Hash& poh_hash,
                                int zstd_level) {
    // 1. Build Agave AppendVec file `accounts/<slot>.0`
    std::vector<std::uint8_t> append_vec;
    append_vec.reserve(64 * 1024);
    std::uint64_t count = 0;
    db.for_each_account(fork_id, [&](const Pubkey& pk, const accounts::AccountView& acc) {
        if (acc.lamports == 0 && acc.data.empty() && !acc.executable) return;
        append_vec_push(append_vec, pk, acc);
        ++count;
    });

    // 2. Build BankFields file `snapshots/<slot>/<slot>` (magic + slot + bank_hash + poh_hash + count)
    std::uint8_t bank_fields[8 + 8 + 32 + 32 + 8]{};
    std::memcpy(bank_fields + 0, "SOLBANK1", 8);
    store_le64(bank_fields + 8, slot);
    std::memcpy(bank_fields + 16, bank_hash.data(), 32);
    std::memcpy(bank_fields + 48, poh_hash.data(), 32);
    store_le64(bank_fields + 80, count);

    // 3. Assemble POSIX ustar tarball
    std::vector<std::uint8_t> tar;
    tar.reserve(append_vec.size() + 4096);

    static constexpr char kVer[] = "1.2.0";
    tar_append_file(tar, "version",
                    std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(kVer), 5));
    const std::string sstr = std::to_string(slot);
    tar_append_file(tar, "snapshots/" + sstr + "/" + sstr,
                    std::span<const std::uint8_t>(bank_fields, sizeof(bank_fields)));
    tar_append_file(tar, "accounts/" + sstr + ".0", append_vec);

    // End-of-archive marker: two 512-byte zero blocks
    tar.insert(tar.end(), 1024, 0);

#if SOLANA_HAS_ZSTD
    const std::size_t bound = ::ZSTD_compressBound(tar.size());
    std::vector<std::uint8_t> compressed(bound);
    const std::size_t csz = ::ZSTD_compress(compressed.data(), bound,
                                            tar.data(), tar.size(), zstd_level);
    if (!::ZSTD_isError(csz)) {
        compressed.resize(csz);
        return compressed;
    }
#else
    (void)zstd_level;
#endif
    return tar;
}

std::optional<MainnetSnapshotMeta>
restore_mainnet_tar_zst_snapshot(std::span<const std::uint8_t> archive_bytes,
                                 accounts::AccountsDb& db,
                                 ForkId target_fork) {
    if (archive_bytes.size() < 4) return std::nullopt;

    std::vector<std::uint8_t> decompressed;
    std::span<const std::uint8_t> tar = archive_bytes;
    bool was_zstd = false;

    // Detect Zstandard magic number (0xFD2FB528 little-endian: 28 B5 2F FD)
    if (load_le32(archive_bytes.data()) == 0xFD2FB528U) {
#if SOLANA_HAS_ZSTD
        unsigned long long dsz = ::ZSTD_getFrameContentSize(archive_bytes.data(), archive_bytes.size());
        if (dsz == ZSTD_CONTENTSIZE_ERROR || dsz == ZSTD_CONTENTSIZE_UNKNOWN || dsz > (1ULL << 31)) {
            return std::nullopt;
        }
        decompressed.resize(static_cast<std::size_t>(dsz));
        std::size_t res = ::ZSTD_decompress(decompressed.data(), decompressed.size(),
                                            archive_bytes.data(), archive_bytes.size());
        if (::ZSTD_isError(res)) return std::nullopt;
        decompressed.resize(res);
        tar = decompressed;
        was_zstd = true;
#else
        return std::nullopt;
#endif
    }

    if (tar.size() < 512) return std::nullopt;

    MainnetSnapshotMeta meta{};
    meta.zstd_compressed = was_zstd;
    bool found_bank = false;
    std::uint64_t loaded_accounts = 0;

    std::size_t off = 0;
    while (off + 512 <= tar.size()) {
        const std::uint8_t* hdr = tar.data() + off;
        // Two zero blocks mark end-of-tar
        bool all_zero = true;
        for (int i = 0; i < 512; ++i) { if (hdr[i] != 0) { all_zero = false; break; } }
        if (all_zero) break;

        std::string name(reinterpret_cast<const char*>(hdr), strnlen(reinterpret_cast<const char*>(hdr), 100));
        const std::uint64_t fsize = parse_octal(hdr + 124, 12);
        off += 512;
        if (off + fsize > tar.size()) return std::nullopt;
        std::span<const std::uint8_t> fdata = tar.subspan(off, static_cast<std::size_t>(fsize));
        off += static_cast<std::size_t>((fsize + 511ULL) & ~511ULL);

        if (name.rfind("snapshots/", 0) == 0 && fdata.size() >= 88 &&
            std::memcmp(fdata.data(), "SOLBANK1", 8) == 0) {
            meta.slot = load_le64(fdata.data() + 8);
            std::memcpy(meta.bank_hash.data(), fdata.data() + 16, 32);
            std::memcpy(meta.poh_hash.data(),  fdata.data() + 48, 32);
            found_bank = true;
        } else if (name.rfind("accounts/", 0) == 0) {
            std::size_t aoff = 0;
            while (aoff + kAppendVecHeaderSize <= fdata.size()) {
                const std::uint8_t* p = fdata.data() + aoff;
                const std::uint64_t dlen = load_le64(p + 8);
                const std::size_t padded = (kAppendVecHeaderSize + static_cast<std::size_t>(dlen) + 7U) & ~std::size_t(7U);
                if (aoff + padded > fdata.size()) return std::nullopt;

                Pubkey pk{};
                std::memcpy(pk.data(), p + 16, 32);
                accounts::Account acc;
                acc.lamports   = load_le64(p + 48);
                acc.rent_epoch = load_le64(p + 56);
                std::memcpy(acc.owner.data(), p + 64, 32);
                acc.executable = (p[96] != 0);
                if (dlen > 0) acc.data.assign(p + 136, p + 136 + dlen);
                db.store(target_fork, pk, acc);
                ++loaded_accounts;
                aoff += padded;
            }
        }
    }

    if (!found_bank) return std::nullopt;
    meta.account_count = loaded_accounts;
    return meta;
}

} // namespace solana::mainnet
