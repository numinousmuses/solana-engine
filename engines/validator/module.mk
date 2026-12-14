# ==============================================================================
# engines/validator/module.mk — Integrated End-to-End Solana Validator Pipeline
# ==============================================================================

MODULES += validator

VALIDATOR_SRCS := engines/validator/validator.cpp
VALIDATOR_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(VALIDATOR_SRCS))
VALIDATOR_LIB  := $(BUILD_DIR)/libsolana_validator.a

ALL_ENGINE_LIBS := \
	$(VALIDATOR_LIB) \
	$(PRODUCTION_LIB) \
	$(REPLAY_LIB) \
	$(EXECUTION_LIB) \
	$(SCHEDULER_LIB) \
	$(ACCOUNTS_LIB) \
	$(SBPF_LIB) \
	$(SHRED_LIB) \
	$(NETWORKING_LIB) \
	$(COMMON_LIB)

$(BUILD_DIR)/engines/validator/%.o: engines/validator/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(VALIDATOR_LIB): $(VALIDATOR_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/test_validator: engines/validator/test_validator.cpp $(ALL_ENGINE_LIBS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(ALL_ENGINE_LIBS) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/bench_validator: engines/validator/bench_validator.cpp $(ALL_ENGINE_LIBS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(ALL_ENGINE_LIBS) $(LD_FLAGS) $(SYS_LIBS) -o $@

.PHONY: test-validator bench-validator
test-validator: $(BUILD_DIR)/test_validator
	@echo "--- Running test_validator ($(MODE)) ---"
	@$(BUILD_DIR)/test_validator

bench-validator: $(BUILD_DIR)/bench_validator
	@echo "--- Running bench_validator ($(MODE)) ---"
	@$(BUILD_DIR)/bench_validator
