# ==============================================================================
# engines/replay/module.mk — Build targets for Parallel Block Replay Engine
# ==============================================================================

MODULES += replay

REPLAY_SRCS := engines/replay/replay_engine.cpp
REPLAY_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(REPLAY_SRCS))
REPLAY_LIB  := $(BUILD_DIR)/libsolana_replay.a

$(BUILD_DIR)/engines/replay/%.o: engines/replay/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(REPLAY_LIB): $(REPLAY_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/test_replay: engines/replay/test_replay.cpp $(REPLAY_LIB) $(EXECUTION_LIB) $(SCHEDULER_LIB) $(ACCOUNTS_LIB) $(SBPF_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(REPLAY_LIB) $(EXECUTION_LIB) $(SCHEDULER_LIB) $(ACCOUNTS_LIB) $(SBPF_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/bench_replay: engines/replay/bench_replay.cpp $(REPLAY_LIB) $(EXECUTION_LIB) $(SCHEDULER_LIB) $(ACCOUNTS_LIB) $(SBPF_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(REPLAY_LIB) $(EXECUTION_LIB) $(SCHEDULER_LIB) $(ACCOUNTS_LIB) $(SBPF_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

.PHONY: test-replay bench-replay
test-replay: $(BUILD_DIR)/test_replay
	@echo "--- Running test_replay ($(MODE)) ---"
	@$(BUILD_DIR)/test_replay

bench-replay: $(BUILD_DIR)/bench_replay
	@echo "--- Running bench_replay ($(MODE)) ---"
	@$(BUILD_DIR)/bench_replay
