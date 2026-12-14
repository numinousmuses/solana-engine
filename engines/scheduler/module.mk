# ==============================================================================
# engines/scheduler/module.mk — Build targets for Parallel Transaction Scheduler
# ==============================================================================

MODULES += scheduler

SCHEDULER_SRCS := \
	engines/scheduler/scheduler.cpp \
	engines/scheduler/speculative_stm.cpp
SCHEDULER_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(SCHEDULER_SRCS))
SCHEDULER_LIB  := $(BUILD_DIR)/libsolana_scheduler.a

$(BUILD_DIR)/engines/scheduler/%.o: engines/scheduler/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(SCHEDULER_LIB): $(SCHEDULER_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/test_scheduler: engines/scheduler/test_scheduler.cpp $(SCHEDULER_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(SCHEDULER_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/bench_scheduler: engines/scheduler/bench_scheduler.cpp $(SCHEDULER_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(SCHEDULER_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

.PHONY: test-scheduler bench-scheduler
test-scheduler: $(BUILD_DIR)/test_scheduler
	@echo "--- Running test_scheduler ($(MODE)) ---"
	@$(BUILD_DIR)/test_scheduler

bench-scheduler: $(BUILD_DIR)/bench_scheduler
	@echo "--- Running bench_scheduler ($(MODE)) ---"
	@$(BUILD_DIR)/bench_scheduler
