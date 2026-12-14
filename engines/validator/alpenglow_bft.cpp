// ============================================================================
// engines/validator/alpenglow_bft.cpp — Alpenglow / Votor (SIMD-0326) Consensus
// ============================================================================

#include "alpenglow_bft.hpp"

#include <cstring>

namespace solana::validator {

namespace {
void build_votor_msg(VotorVoteKind kind, Slot slot, const Hash& bh, std::uint8_t out[45]) noexcept {
    std::memcpy(out + 0, "votr", 4);
    out[4] = static_cast<std::uint8_t>(kind);
    store_le64(out + 5, slot);
    std::memcpy(out + 13, bh.data(), 32);
}
} // namespace

VotorVote VotorVote::create_signed(const crypto::Keypair& kp,
                                   VotorVoteKind kind,
                                   Slot slot,
                                   const Hash& block_hash) noexcept {
    VotorVote v{kind, slot, block_hash, kp.pubkey, {}};
    std::uint8_t msg[45];
    build_votor_msg(kind, slot, block_hash, msg);
    v.signature = crypto::ed25519_sign(kp, msg);
    return v;
}

bool VotorVote::verify() const noexcept {
    std::uint8_t msg[45];
    build_votor_msg(kind, slot, block_hash, msg);
    return crypto::ed25519_verify(voter, msg, signature);
}

AlpenglowVotor::AlpenglowVotor(const LeaderSchedule& schedule) : schedule_(schedule) {}

bool AlpenglowVotor::process_vote(const VotorVote& vote) {
    if (!vote.verify()) return false;

    std::lock_guard<std::mutex> lk(mu_);
    const std::uint64_t total = schedule_.total_active_stake();
    if (total == 0 || schedule_.stake_of(vote.voter) == 0) return false;
    if (equivocators_.contains(vote.voter)) return false;

    auto sum_stake = [&](const std::unordered_set<Pubkey, PubkeyHash>& voters) -> std::uint64_t {
        std::uint64_t s = 0;
        for (const auto& pk : voters) {
            if (!equivocators_.contains(pk)) s += schedule_.stake_of(pk);
        }
        return s;
    };

    const std::uint64_t thresh60 = (total * 60ULL + 99ULL) / 100ULL;
    const std::uint64_t thresh80 = (total * 80ULL + 99ULL) / 100ULL;

    if (vote.kind == VotorVoteKind::Notarize) {
        VoterSlotKey vsk{vote.voter, vote.slot};
        auto sit = notarize_seen_.find(vsk);
        if (sit != notarize_seen_.end()) {
            if (sit->second != vote.block_hash) {
                equivocators_.insert(vote.voter);
                return false; // Equivocating double-notarize slashed!
            }
            return true;
        }
        notarize_seen_[vsk] = vote.block_hash;

        auto& nv = notarize_voters_[HashKey{vote.slot, vote.block_hash}];
        nv.insert(vote.voter);
        const std::uint64_t nstake = sum_stake(nv);

        if (nstake >= thresh80) {
            auto& cert = certs_[vote.slot];
            cert.slot           = vote.slot;
            cert.block_hash     = vote.block_hash;
            cert.path           = FinalityPath::FastOneRound80;
            cert.notarize_stake = nstake;
            cert.signer_count   = nv.size();
            if (vote.slot > highest_finalized_) highest_finalized_ = vote.slot;
        }
        return true;
    }

    if (vote.kind == VotorVoteKind::Finalize) {
        HashKey hk{vote.slot, vote.block_hash};
        auto& fv = finalize_voters_[hk];
        fv.insert(vote.voter);
        const std::uint64_t fstake = sum_stake(fv);
        auto nit = notarize_voters_.find(hk);
        const std::uint64_t nstake = (nit != notarize_voters_.end()) ? sum_stake(nit->second) : 0ULL;

        if (nstake >= thresh60 && fstake >= thresh60) {
            auto& cert = certs_[vote.slot];
            if (cert.path != FinalityPath::FastOneRound80) {
                cert.slot           = vote.slot;
                cert.block_hash     = vote.block_hash;
                cert.path           = FinalityPath::SlowTwoRound60;
                cert.notarize_stake = nstake;
                cert.finalize_stake = fstake;
                cert.signer_count   = fv.size();
                if (vote.slot > highest_finalized_) highest_finalized_ = vote.slot;
            }
        }
        return true;
    }

    if (vote.kind == VotorVoteKind::Skip) {
        auto& sv = skip_voters_[vote.slot];
        sv.insert(vote.voter);
        const std::uint64_t sstake = sum_stake(sv);
        if (sstake >= thresh60 && !certs_.contains(vote.slot)) {
            SlotCertificate cert{};
            cert.slot         = vote.slot;
            cert.path         = FinalityPath::Skipped60;
            cert.skip_stake   = sstake;
            cert.signer_count = sv.size();
            certs_[vote.slot] = cert;
        }
        return true;
    }

    return false;
}

bool AlpenglowVotor::is_notarized(Slot slot, const Hash& block_hash) const {
    std::lock_guard<std::mutex> lk(mu_);
    const std::uint64_t total = schedule_.total_active_stake();
    const std::uint64_t thresh60 = (total * 60ULL + 99ULL) / 100ULL;
    auto it = notarize_voters_.find(HashKey{slot, block_hash});
    if (it == notarize_voters_.end()) return false;
    std::uint64_t s = 0;
    for (const auto& pk : it->second) {
        if (!equivocators_.contains(pk)) s += schedule_.stake_of(pk);
    }
    return total > 0 && s >= thresh60;
}

bool AlpenglowVotor::is_finalized(Slot slot) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = certs_.find(slot);
    return it != certs_.end() &&
           (it->second.path == FinalityPath::FastOneRound80 ||
            it->second.path == FinalityPath::SlowTwoRound60);
}

bool AlpenglowVotor::is_skipped(Slot slot) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = certs_.find(slot);
    return it != certs_.end() && it->second.path == FinalityPath::Skipped60;
}

Slot AlpenglowVotor::highest_finalized_slot() const {
    std::lock_guard<std::mutex> lk(mu_);
    return highest_finalized_;
}

std::optional<SlotCertificate> AlpenglowVotor::certificate_for(Slot slot) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = certs_.find(slot);
    return (it != certs_.end()) ? std::optional<SlotCertificate>(it->second) : std::nullopt;
}

std::size_t AlpenglowVotor::equivocator_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return equivocators_.size();
}

} // namespace solana::validator
