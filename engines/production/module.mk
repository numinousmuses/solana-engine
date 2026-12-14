# ==============================================================================
# engines/production/module.mk — Build targets for Leader Block Producer
# ==============================================================================

MODULES += production

PRODUCTION_SRCS := \
	engines/production/production_engine.cpp \
	engines/production/bundle_auction.cpp
PRODUCTION_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(PRODUCTION_SRCS))
PRODUCTION_LIB  := $(BUILD_DIR)/libsolana_production.a

$(BUILD_DIR)/engines/production/%.o: engines/production/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(PRODUCTION_LIB): $(PRODUCTION_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/test_production: engines/production/test_production.cpp $(PRODUCTION_LIB) $(REPLAY_LIB) $(EXECUTION_LIB) $(SCHEDULER_LIB) $(ACCOUNTS_LIB) $(SBPF_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(PRODUCTION_LIB) $(REPLAY_LIB) $(EXECUTION_LIB) $(SCHEDULER_LIB) $(ACCOUNTS_LIB) $(SBPF_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/bench_production: engines/production/bench_production.cpp $(PRODUCTION_LIB) $(REPLAY_LIB) $(EXECUTION_LIB) $(SCHEDULER_LIB) $(ACCOUNTS_LIB) $(SBPF_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(PRODUCTION_LIB) $(REPLAY_LIB) $(EXECUTION_LIB) $(SCHEDULER_LIB) $(ACCOUNTS_LIB) $(SBPF_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

.PHONY: test-production bench-production
test-production: $(BUILD_DIR)/test_production
	@echo "--- Running test_production ($(MODE)) ---"
	@$(BUILD_DIR)/test_production

bench-production: $(BUILD_DIR)/bench_production
	@echo "--- Running bench_production ($(MODE)) ---"
	@$(BUILD_DIR)/bench_production
