# ==============================================================================
# engines/execution/module.mk — Build targets for Transaction Execution Engine
# ==============================================================================

MODULES += execution

EXECUTION_SRCS := \
	engines/execution/execution_engine.cpp \
	engines/execution/mainnet_programs.cpp
EXECUTION_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(EXECUTION_SRCS))
EXECUTION_LIB  := $(BUILD_DIR)/libsolana_execution.a

$(BUILD_DIR)/engines/execution/%.o: engines/execution/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(EXECUTION_LIB): $(EXECUTION_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/test_execution: engines/execution/test_execution.cpp $(EXECUTION_LIB) $(SCHEDULER_LIB) $(ACCOUNTS_LIB) $(SBPF_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(EXECUTION_LIB) $(SCHEDULER_LIB) $(ACCOUNTS_LIB) $(SBPF_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/bench_execution: engines/execution/bench_execution.cpp $(EXECUTION_LIB) $(SCHEDULER_LIB) $(ACCOUNTS_LIB) $(SBPF_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(EXECUTION_LIB) $(SCHEDULER_LIB) $(ACCOUNTS_LIB) $(SBPF_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

.PHONY: test-execution bench-execution
test-execution: $(BUILD_DIR)/test_execution
	@echo "--- Running test_execution ($(MODE)) ---"
	@$(BUILD_DIR)/test_execution

bench-execution: $(BUILD_DIR)/bench_execution
	@echo "--- Running bench_execution ($(MODE)) ---"
	@$(BUILD_DIR)/bench_execution
