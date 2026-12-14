#pragma once
// ============================================================================
// common/test_macros.hpp — Unconditional Test Assertions (Never Stripped!)
// ============================================================================
// TEACHING NOTE:
// Standard `assert()` disappears when `-DNDEBUG` is enabled (release builds!).
// Release-mode optimizations (-O3 -flto) can expose subtle aliasing, signed
// overflow, or JIT encoding bugs that never appear at -O0. Always use CHECK()
// in test suites so every invariant is verified under release, ASan, and TSan!
// ============================================================================

#include <cstdio>
#include <cstdlib>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) [[unlikely]] {                                              \
            std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n",                  \
                         __FILE__, __LINE__, #cond);                             \
            std::abort();                                                        \
        }                                                                        \
    } while (0)
