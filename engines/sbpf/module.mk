# ==============================================================================
# engines/sbpf/module.mk — Build targets for sBPF Verifier, Interpreter & ARM64 JIT
# ==============================================================================

MODULES += sbpf

SBPF_SRCS := \
	engines/sbpf/sbpf_interpreter.cpp \
	engines/sbpf/sbpf_jit_arm64.cpp \
	engines/sbpf/sbpf_jit_x86_64.cpp \
	engines/sbpf/elf_loader.cpp

SBPF_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(SBPF_SRCS))
SBPF_LIB  := $(BUILD_DIR)/libsolana_sbpf.a

$(BUILD_DIR)/engines/sbpf/%.o: engines/sbpf/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(SBPF_LIB): $(SBPF_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/test_sbpf: engines/sbpf/test_sbpf.cpp $(SBPF_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(SBPF_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/bench_sbpf: engines/sbpf/bench_sbpf.cpp $(SBPF_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(SBPF_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

.PHONY: test-sbpf bench-sbpf
test-sbpf: $(BUILD_DIR)/test_sbpf
	@echo "--- Running test_sbpf ($(MODE)) ---"
	@$(BUILD_DIR)/test_sbpf

bench-sbpf: $(BUILD_DIR)/bench_sbpf
	@echo "--- Running bench_sbpf ($(MODE)) ---"
	@$(BUILD_DIR)/bench_sbpf
