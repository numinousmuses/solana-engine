# ==============================================================================
# engines/shred/module.mk — Build targets for NEON Reed-Solomon & Merkle Shreds
# ==============================================================================

MODULES += shred

SHRED_SRCS := \
	engines/shred/reed_solomon.cpp \
	engines/shred/shred_engine.cpp

SHRED_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(SHRED_SRCS))
SHRED_LIB  := $(BUILD_DIR)/libsolana_shred.a

$(BUILD_DIR)/engines/shred/%.o: engines/shred/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(SHRED_LIB): $(SHRED_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/test_shred: engines/shred/test_shred.cpp $(SHRED_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(SHRED_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/bench_shred: engines/shred/bench_shred.cpp $(SHRED_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(SHRED_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

.PHONY: test-shred bench-shred
test-shred: $(BUILD_DIR)/test_shred
	@echo "--- Running test_shred ($(MODE)) ---"
	@$(BUILD_DIR)/test_shred

bench-shred: $(BUILD_DIR)/bench_shred
	@echo "--- Running bench_shred ($(MODE)) ---"
	@$(BUILD_DIR)/bench_shred
