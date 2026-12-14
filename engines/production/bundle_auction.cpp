// ============================================================================
// engines/production/bundle_auction.cpp — MEV Bundle Auction & MWIS Block Builder
// ============================================================================

#include "bundle_auction.hpp"

#include <algorithm>
#include <numeric>
#include <unordered_map>
#include <unordered_set>

namespace solana::prod {

namespace {

struct CandidateItem {
    bool                            is_bundle{false};
    std::uint64_t                   bundle_id{0};
    std::vector<proto::Transaction> txs;
    Lamports                        value{0};
    ComputeUnits                    cu{0};
    std::uint64_t                   arrival_ns{0};
    std::vector<Pubkey>             write_keys;
    std::vector<Pubkey>             read_keys;
    std::vector<std::size_t>        conflicts; // Adjacency list in conflict graph!
};

bool items_conflict(const CandidateItem& a, const CandidateItem& b) noexcept {
    // Two items conflict in the same execution wave if one writes a key the other reads or writes!
    for (const auto& wa : a.write_keys) {
        for (const auto& wb : b.write_keys) if (wa == wb) return true;
        for (const auto& rb : b.read_keys)  if (wa == rb) return true;
    }
    for (const auto& wb : b.write_keys) {
        for (const auto& ra : a.read_keys)  if (wb == ra) return true;
    }
    return false;
}

void extract_locks(CandidateItem& item) {
    std::unordered_set<Pubkey, PubkeyHash> wr, rd;
    for (const auto& tx : item.txs) {
        for (std::size_t i = 0; i < tx.account_keys.size(); ++i) {
            if (tx.is_writable(i)) wr.insert(tx.account_keys[i]);
            else                   rd.insert(tx.account_keys[i]);
        }
    }
    item.write_keys.assign(wr.begin(), wr.end());
    for (const auto& k : rd) {
        if (!wr.contains(k)) item.read_keys.push_back(k);
    }
}

struct Solution {
    std::vector<std::uint8_t> selected;
    Lamports                  total_value{0};
    ComputeUnits              total_cu{0};
    std::unordered_map<Pubkey, ComputeUnits, PubkeyHash> acct_write_cu;
};

bool can_add(const Solution& sol, const CandidateItem& it, const BlockBuildConfig& cfg) {
    if (sol.total_cu + it.cu > cfg.max_block_cu) return false;
    for (const auto& wk : it.write_keys) {
        auto ait = sol.acct_write_cu.find(wk);
        ComputeUnits cur = (ait != sol.acct_write_cu.end()) ? ait->second : 0ULL;
        if (cur + it.cu > cfg.max_account_write_cu) return false;
    }
    return true;
}

void add_item(Solution& sol, std::size_t idx, const CandidateItem& it) {
    sol.selected[idx] = 1;
    sol.total_value += it.value;
    sol.total_cu    += it.cu;
    for (const auto& wk : it.write_keys) sol.acct_write_cu[wk] += it.cu;
}

void remove_item(Solution& sol, std::size_t idx, const CandidateItem& it) {
    sol.selected[idx] = 0;
    sol.total_value -= it.value;
    sol.total_cu    -= it.cu;
    for (const auto& wk : it.write_keys) sol.acct_write_cu[wk] -= it.cu;
}

Solution build_greedy_order(const std::vector<CandidateItem>& items,
                            const std::vector<std::size_t>& order,
                            const BlockBuildConfig& cfg) {
    Solution sol;
    sol.selected.assign(items.size(), 0);
    for (std::size_t idx : order) {
        if (can_add(sol, items[idx], cfg)) {
            add_item(sol, idx, items[idx]);
        }
    }
    return sol;
}

} // namespace

BlockBuildResult CombinatorialBlockBuilder::build_optimal_block(
    const std::vector<proto::Transaction>& single_txs,
    const std::vector<TxBundle>& bundles,
    const BlockBuildConfig& cfg,
    accounts::AccountsDb* db,
    ForkId parent_fork,
    exec::ProgramCache* cache) {

    BlockBuildResult res;
    std::vector<CandidateItem> items;
    items.reserve(single_txs.size() + bundles.size());

    // 1. Ingest single transactions (causal arrival-time filter!)
    for (const auto& tx : single_txs) {
        if (tx.arrival_time_ns > cfg.cutoff_arrival_ns) continue;
        CandidateItem ci;
        ci.is_bundle  = false;
        ci.txs        = {tx};
        ci.value      = tx.total_fee_lamports();
        ci.cu         = std::max<ComputeUnits>(1, tx.compute_unit_limit);
        ci.arrival_ns = tx.arrival_time_ns;
        extract_locks(ci);
        items.push_back(std::move(ci));
    }

    // 2. Ingest & optionally atomically simulate MEV Bundles!
    for (const auto& b : bundles) {
        if (b.txs.empty() || b.txs.size() > 5 || b.arrival_ns > cfg.cutoff_arrival_ns) continue;

        if (cfg.simulate_bundles && db && cache) {
            ForkId sim_fork = db->create_fork(parent_fork, 0);
            exec::ExecutionEngine eng(*db, *cache, {false, true, 4});
            bool all_ok = true;
            for (const auto& tx : b.txs) {
                auto r = eng.execute_transaction(sim_fork, tx);
                if (r.error != exec::TxError::Ok) {
                    all_ok = false;
                    break;
                }
            }
            if (!all_ok) {
                ++res.bundles_simulated_rejected;
                continue; // Atomic bundle rollback: reject entire bundle!
            }
        }

        CandidateItem ci;
        ci.is_bundle  = true;
        ci.bundle_id  = b.bundle_id;
        ci.txs        = b.txs;
        ci.value      = b.tip_lamports;
        ci.cu         = 0;
        ci.arrival_ns = b.arrival_ns;
        for (const auto& tx : b.txs) {
            ci.value += tx.total_fee_lamports();
            ci.cu    += std::max<ComputeUnits>(1, tx.compute_unit_limit);
        }
        extract_locks(ci);
        items.push_back(std::move(ci));
    }

    if (items.empty()) return res;

    // 3. Build conflict adjacency graph (using inverted index by write/read keys for O(N * deg)!)
    std::unordered_map<Pubkey, std::vector<std::size_t>, PubkeyHash> key_users;
    for (std::size_t i = 0; i < items.size(); ++i) {
        for (const auto& wk : items[i].write_keys) key_users[wk].push_back(i);
    }
    for (std::size_t i = 0; i < items.size(); ++i) {
        std::unordered_set<std::size_t> seen;
        auto check_key = [&](const Pubkey& k) {
            auto it = key_users.find(k);
            if (it == key_users.end()) return;
            for (std::size_t j : it->second) {
                if (j != i && seen.insert(j).second && items_conflict(items[i], items[j])) {
                    items[i].conflicts.push_back(j);
                }
            }
        };
        for (const auto& wk : items[i].write_keys) check_key(wk);
        for (const auto& rk : items[i].read_keys)  check_key(rk);
    }

    // 4. Compute FIFO and Greedy Fee-Density baselines (for honest measurement!)
    std::vector<std::size_t> fifo_ord(items.size());
    std::iota(fifo_ord.begin(), fifo_ord.end(), 0);
    std::sort(fifo_ord.begin(), fifo_ord.end(), [&](std::size_t a, std::size_t b) {
        return items[a].arrival_ns < items[b].arrival_ns;
    });
    Solution fifo_sol = build_greedy_order(items, fifo_ord, cfg);
    res.fifo_baseline_value = fifo_sol.total_value;

    std::vector<std::size_t> density_ord(items.size());
    std::iota(density_ord.begin(), density_ord.end(), 0);
    std::sort(density_ord.begin(), density_ord.end(), [&](std::size_t a, std::size_t b) {
        return static_cast<__uint128_t>(items[a].value) * items[b].cu >
               static_cast<__uint128_t>(items[b].value) * items[a].cu;
    });
    Solution greedy_sol = build_greedy_order(items, density_ord, cfg);
    res.greedy_baseline_value = greedy_sol.total_value;

    // 5. Multi-Start Combinatorial Seed + Anytime Evict-and-Replace Local Search!
    // Seed 2: pure descending total value (captures large high-tip bundles!)
    std::vector<std::size_t> val_ord(items.size());
    std::iota(val_ord.begin(), val_ord.end(), 0);
    std::sort(val_ord.begin(), val_ord.end(), [&](std::size_t a, std::size_t b) {
        return items[a].value > items[b].value;
    });
    Solution val_sol = build_greedy_order(items, val_ord, cfg);

    // Seed 3: conflict-penalized value / (cu * (1 + conflict_deg))
    std::vector<std::size_t> mwis_ord(items.size());
    std::iota(mwis_ord.begin(), mwis_ord.end(), 0);
    std::sort(mwis_ord.begin(), mwis_ord.end(), [&](std::size_t a, std::size_t b) {
        double sa = static_cast<double>(items[a].value) /
                    (static_cast<double>(items[a].cu) * (1.0 + 0.25 * static_cast<double>(items[a].conflicts.size())));
        double sb = static_cast<double>(items[b].value) /
                    (static_cast<double>(items[b].cu) * (1.0 + 0.25 * static_cast<double>(items[b].conflicts.size())));
        return sa > sb;
    });
    Solution mwis_sol = build_greedy_order(items, mwis_ord, cfg);

    Solution best = (greedy_sol.total_value >= val_sol.total_value) ? greedy_sol : val_sol;
    if (mwis_sol.total_value > best.total_value) best = mwis_sol;

    // Phase 2: Anytime Evict-and-Replace Local Search!
    // For each high-value UNSELECTED item `u`, find the minimum-value set of selected
    // conflicting (or hot-account-cap-blocking) items whose eviction makes room for `u`.
    // If `value(u) > sum(evicted)`, commit the swap and greedily backfill freed capacity!
    for (std::size_t iter = 0; iter < cfg.max_local_search_iters; ++iter) {
        bool improved = false;
        for (std::size_t u : val_ord) {
            if (best.selected[u]) continue;
            if (can_add(best, items[u], cfg)) {
                add_item(best, u, items[u]);
                improved = true;
                ++res.local_search_improvements;
                continue;
            }

            // Collect selected items blocking `u` on per-account write CU or block CU
            std::vector<std::size_t> blockers;
            for (std::size_t c : items[u].conflicts) {
                if (best.selected[c]) blockers.push_back(c);
            }
            // Sort blockers ascending by value-per-CU so we evict cheapest first
            std::sort(blockers.begin(), blockers.end(), [&](std::size_t a, std::size_t b) {
                return static_cast<__uint128_t>(items[a].value) * items[b].cu <
                       static_cast<__uint128_t>(items[b].value) * items[a].cu;
            });

            std::vector<std::size_t> evicted;
            Lamports evicted_val = 0;
            for (std::size_t bidx : blockers) {
                if (can_add(best, items[u], cfg)) break;
                remove_item(best, bidx, items[bidx]);
                evicted.push_back(bidx);
                evicted_val += items[bidx].value;
                if (evicted_val >= items[u].value) break; // Not profitable -> stop early!
            }

            if (evicted_val < items[u].value && can_add(best, items[u], cfg)) {
                add_item(best, u, items[u]);
                // Backfill any newly freed CU/account space greedily
                for (std::size_t fill : density_ord) {
                    if (!best.selected[fill] && can_add(best, items[fill], cfg)) {
                        add_item(best, fill, items[fill]);
                    }
                }
                improved = true;
                ++res.local_search_improvements;
                break;
            } else {
                // Roll back tentative evictions
                for (std::size_t bidx : evicted) add_item(best, bidx, items[bidx]);
            }
        }
        if (!improved) break;
    }

    // 6. Emit final ordered transactions (highest-value bundles/txs first!)
    for (std::size_t idx : val_ord) {
        if (!best.selected[idx]) continue;
        if (items[idx].is_bundle) res.included_bundle_ids.push_back(items[idx].bundle_id);
        for (const auto& tx : items[idx].txs) res.ordered_txs.push_back(tx);
    }
    res.total_fee_and_tip_value = best.total_value;
    res.total_cu_used           = best.total_cu;
    return res;
}

} // namespace solana::prod
