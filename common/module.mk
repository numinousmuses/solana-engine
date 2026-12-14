# ==============================================================================
# common/module.mk — Build targets for shared primitives, crypto, rings & wire
# ==============================================================================

MODULES += common

COMMON_SRCS := \
	common/cryptography/sha256.cpp \
	common/cryptography/ed25519.cpp

COMMON_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(COMMON_SRCS))
COMMON_LIB  := $(BUILD_DIR)/libsolana_common.a

$(BUILD_DIR)/common/%.o: common/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(COMMON_LIB): $(COMMON_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/test_common: common/test_common.cpp $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/bench_common: common/bench_common.cpp $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

.PHONY: test-common bench-common
test-common: $(BUILD_DIR)/test_common
	@echo "--- Running test_common ($(MODE)) ---"
	@$(BUILD_DIR)/test_common

bench-common: $(BUILD_DIR)/bench_common
	@echo "--- Running bench_common ($(MODE)) ---"
	@$(BUILD_DIR)/bench_common
