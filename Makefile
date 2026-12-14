# ==============================================================================
# solana-engine — Top-Level Build, Test, and Benchmark System
# ==============================================================================
# Designed to require ZERO external build-system generators (only GNU Make + a
# C++23 compiler). Every compiler flag is documented so a reader studying the
# repo can understand *why* each performance and safety option exists.
#
# Quick start:
#   make test-all              # Build & run all unit/integration/differential tests
#   make bench-all             # Build & run all standalone benchmarks
#   make MODE=asan test-all    # Run all tests under AddressSanitizer + UBSan
#   make MODE=tsan test-all    # Run all tests under ThreadSanitizer
#   make test-<module>         # e.g. make test-common, make test-sbpf, make test-shred
#   make bench-<module>        # e.g. make bench-sbpf, make bench-accounts
# ==============================================================================

CXX       ?= clang++
AR        ?= ar
MODE      ?= release
UNAME_S   := $(shell uname -s)
UNAME_M   := $(shell uname -m)

# Base C++23 flags: strict warnings so subtle UB / narrowing / sign bugs are caught early.
CXXFLAGS_BASE := -std=c++23 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion
INCLUDES      := -I. -Icommon -Iengines -Ibenchmarks

# Architecture tuning:
#   - On Apple Silicon (arm64 Darwin), `-mcpu=native` unlocks ARMv8.5+/v9 crypto
#     (SHA256, SHA512, PMULL, AES), LSE atomics, and NEON/DotProd scheduling.
#   - On x86_64 Linux, `-march=native` unlocks AVX2 / AVX-512 / SHA-NI / PCLMULQDQ.
ifeq ($(UNAME_M),arm64)
  ARCH_FLAGS := -mcpu=native
else ifeq ($(UNAME_M),aarch64)
  ARCH_FLAGS := -mcpu=native
else
  ARCH_FLAGS := -march=native
endif

# Build modes:
#   release : Full optimization (-O3), architecture tuning, LTO, assertions disabled.
#   profile : Same as release, but keeps frame pointers + debug symbols for sampling profilers.
#   debug   : Unoptimized with full debug info and assertions enabled.
#   asan    : AddressSanitizer + UndefinedBehaviorSanitizer for memory/UB verification.
#   tsan    : ThreadSanitizer for data-race detection in concurrent subsystems.
ifeq ($(MODE),release)
  OPT_FLAGS := -O3 $(ARCH_FLAGS) -DNDEBUG -flto
  LD_FLAGS  := -flto
else ifeq ($(MODE),profile)
  OPT_FLAGS := -O3 $(ARCH_FLAGS) -DNDEBUG -g -fno-omit-frame-pointer
  LD_FLAGS  :=
else ifeq ($(MODE),debug)
  OPT_FLAGS := -O0 -g -fno-omit-frame-pointer
  LD_FLAGS  :=
else ifeq ($(MODE),asan)
  OPT_FLAGS := -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
  LD_FLAGS  := -fsanitize=address,undefined
else ifeq ($(MODE),tsan)
  OPT_FLAGS := -O1 -g -fno-omit-frame-pointer -fsanitize=thread
  LD_FLAGS  := -fsanitize=thread
else
  $(error Unknown MODE='$(MODE)'. Expected: release, profile, debug, asan, tsan)
endif

ifeq ($(UNAME_S),Darwin)
  SYS_LIBS := -lpthread
else
  SYS_LIBS := -lpthread -ldl -lrt -luring -lzstd -lssl -lcrypto -lsecp256k1
endif

CXXFLAGS := $(CXXFLAGS_BASE) $(OPT_FLAGS) $(INCLUDES) -MMD -MP
BUILD_DIR := build/$(MODE)

# Module registry (populated incrementally as each subsystem is built & verified).
# Each module under common/ or engines/ may define a module.mk fragment.
MODULES :=

-include common/module.mk
-include engines/sbpf/module.mk
-include engines/accounts/module.mk
-include engines/scheduler/module.mk
-include engines/execution/module.mk
-include engines/replay/module.mk
-include engines/production/module.mk
-include engines/shred/module.mk
-include engines/networking/module.mk
-include engines/validator/module.mk
-include benchmarks/module.mk

.PHONY: all clean help test-all bench-all info

all: test-all

info:
	@echo "Host:     $(UNAME_S) $(UNAME_M)"
	@echo "Compiler: $(shell $(CXX) --version | head -n 1)"
	@echo "Mode:     $(MODE)"
	@echo "CXXFLAGS: $(CXXFLAGS)"
	@echo "Modules:  $(MODULES)"

test-all: $(addprefix test-,$(MODULES))
	@echo "=== ALL MODULE TESTS PASSED ($(MODE)) ==="

bench-all: $(addprefix bench-,$(MODULES))
	@echo "=== ALL MODULE BENCHMARKS COMPLETED ($(MODE)) ==="

clean:
	rm -rf build/

help:
	@echo "Targets: test-all, bench-all, info, clean, test-<module>, bench-<module>"
	@echo "Modes:   MODE=release (default) | profile | debug | asan | tsan"
