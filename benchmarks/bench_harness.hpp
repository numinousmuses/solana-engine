#pragma once
// ============================================================================
// benchmarks/bench_harness.hpp — Reproducible Statistical Benchmark Harness
// ============================================================================
// TEACHING NOTE:
// Single-run wall-clock timings are notoriously noisy due to CPU frequency
// scaling, OS interrupts, and cold caches. Our harness enforces disciplined
// benchmarking methodology:
//   1. Dedicated warmup phase to stabilize branch predictors & caches.
//   2. Repeated independent timed samples (`trials >= 9`).
//   3. Full order statistics: min, median (p50), p95, p99, mean, stddev,
//      and 95% confidence interval (1.96 * stddev / sqrt(n)).
//   4. Compiler optimization barriers (`do_not_optimize`, `clobber_memory`) so
//      clang -O3 cannot dead-code-eliminate the benchmarked kernel.
//   5. Clean table + machine-readable JSON output for `results/`.
// ============================================================================

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace solana::bench {

template <typename T>
inline void do_not_optimize(const T& val) noexcept {
    asm volatile("" : : "r,m"(val) : "memory");
}

inline void clobber_memory() noexcept {
    asm volatile("" : : : "memory");
}

struct BenchStats {
    std::string name;
    std::string unit;          // e.g., "ops/s", "GB/s", "MIPS", "tx/s"
    std::size_t trials{0};
    double      ops_per_trial{1.0};
    double      bytes_per_trial{0.0};

    double median_ns{0.0};
    double mean_ns{0.0};
    double stddev_ns{0.0};
    double ci95_ns{0.0};
    double min_ns{0.0};
    double p95_ns{0.0};
    double p99_ns{0.0};

    double ns_per_op() const noexcept { return median_ns / ops_per_trial; }
    double ops_per_sec() const noexcept { return (ops_per_trial * 1e9) / median_ns; }
    double gb_per_sec() const noexcept { return bytes_per_trial / median_ns; } // bytes / ns == GB/s
};

template <typename Fn>
[[nodiscard]] inline BenchStats run_bench(const std::string& name,
                                          std::size_t warmup_trials,
                                          std::size_t measured_trials,
                                          double ops_per_trial,
                                          Fn&& fn,
                                          double bytes_per_trial = 0.0,
                                          const std::string& unit = "ops/s") {
    for (std::size_t w = 0; w < warmup_trials; ++w) {
        fn();
        clobber_memory();
    }

    std::vector<double> samples_ns;
    samples_ns.reserve(measured_trials);
    for (std::size_t t = 0; t < measured_trials; ++t) {
        clobber_memory();
        auto t0 = std::chrono::steady_clock::now();
        fn();
        clobber_memory();
        auto t1 = std::chrono::steady_clock::now();
        double ns = std::chrono::duration<double, std::nano>(t1 - t0).count();
        samples_ns.push_back(ns);
    }

    std::sort(samples_ns.begin(), samples_ns.end());
    const std::size_t n = samples_ns.size();
    double sum = 0.0;
    for (double s : samples_ns) sum += s;
    double mean = sum / static_cast<double>(n);

    double var = 0.0;
    for (double s : samples_ns) {
        double d = s - mean;
        var += d * d;
    }
    double stddev = (n > 1) ? std::sqrt(var / static_cast<double>(n - 1)) : 0.0;

    auto pct = [&](double p) -> double {
        double idx = p * static_cast<double>(n - 1);
        std::size_t lo = static_cast<std::size_t>(idx);
        std::size_t hi = (lo + 1 < n) ? (lo + 1) : lo;
        double frac = idx - static_cast<double>(lo);
        return samples_ns[lo] * (1.0 - frac) + samples_ns[hi] * frac;
    };

    BenchStats st;
    st.name            = name;
    st.unit            = unit;
    st.trials          = n;
    st.ops_per_trial   = ops_per_trial;
    st.bytes_per_trial = bytes_per_trial;
    st.min_ns          = samples_ns.front();
    st.median_ns       = pct(0.50);
    st.p95_ns          = pct(0.95);
    st.p99_ns          = pct(0.99);
    st.mean_ns         = mean;
    st.stddev_ns       = stddev;
    st.ci95_ns         = 1.96 * stddev / std::sqrt(static_cast<double>(n));
    return st;
}

inline void print_stats(const BenchStats& st) {
    double rel_ci_pct = (st.mean_ns > 0.0) ? (100.0 * st.ci95_ns / st.mean_ns) : 0.0;
    if (st.bytes_per_trial > 0.0) {
        std::printf("%-42s | %9.2f ns/op | %11.3f GB/s | %12.0f %s | +/-%.2f%% (n=%zu)\n",
                    st.name.c_str(), st.ns_per_op(), st.gb_per_sec(),
                    st.ops_per_sec(), st.unit.c_str(), rel_ci_pct, st.trials);
    } else {
        std::printf("%-42s | %9.2f ns/op | %14.1f %s | p95=%8.2f | +/-%.2f%% (n=%zu)\n",
                    st.name.c_str(), st.ns_per_op(), st.ops_per_sec(),
                    st.unit.c_str(), st.p95_ns / st.ops_per_trial, rel_ci_pct, st.trials);
    }
}

inline void write_json(const std::string& path, const std::vector<BenchStats>& rows) {
    std::ofstream f(path);
    if (!f) return;
    f << "{\n  \"benchmarks\": [\n";
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        f << "    {\n"
          << "      \"name\": \"" << r.name << "\",\n"
          << "      \"trials\": " << r.trials << ",\n"
          << "      \"ns_per_op\": " << std::fixed << std::setprecision(4) << r.ns_per_op() << ",\n"
          << "      \"ops_per_sec\": " << std::fixed << std::setprecision(2) << r.ops_per_sec() << ",\n"
          << "      \"gb_per_sec\": " << std::fixed << std::setprecision(4) << r.gb_per_sec() << ",\n"
          << "      \"median_ns\": " << r.median_ns << ",\n"
          << "      \"p95_ns\": " << r.p95_ns << ",\n"
          << "      \"p99_ns\": " << r.p99_ns << ",\n"
          << "      \"ci95_ns\": " << r.ci95_ns << "\n"
          << "    }" << (i + 1 < rows.size() ? "," : "") << "\n";
    }
    f << "  ]\n}\n";
}

} // namespace solana::bench
