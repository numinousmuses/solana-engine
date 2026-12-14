# ==============================================================================
# engines/validator/module.mk — Complete Standalone Solana Validator & Cluster
# ==============================================================================

MODULES += validator

VALIDATOR_SRCS := \
	engines/validator/validator.cpp \
	engines/validator/consensus.cpp \
	engines/validator/gossip.cpp \
	engines/validator/blockstore_repair.cpp \
	engines/validator/snapshot.cpp \
	engines/validator/mainnet_snapshot.cpp \
	engines/validator/rpc_server.cpp \
	engines/validator/geyser_stream.cpp \
	engines/validator/alpenglow_bft.cpp \
	engines/validator/tile_supervisor.cpp \
	engines/validator/full_validator.cpp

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

$(BUILD_DIR)/solana-validator: engines/validator/main.cpp $(ALL_ENGINE_LIBS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(ALL_ENGINE_LIBS) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/test_validator: engines/validator/test_validator.cpp $(ALL_ENGINE_LIBS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(ALL_ENGINE_LIBS) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/test_cluster_validator: engines/validator/test_cluster_validator.cpp $(ALL_ENGINE_LIBS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(ALL_ENGINE_LIBS) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/test_mainnet_parity: engines/validator/test_mainnet_parity.cpp $(ALL_ENGINE_LIBS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(ALL_ENGINE_LIBS) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/test_5x_pillars: engines/validator/test_5x_pillars.cpp $(ALL_ENGINE_LIBS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(ALL_ENGINE_LIBS) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/bench_validator: engines/validator/bench_validator.cpp $(ALL_ENGINE_LIBS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(ALL_ENGINE_LIBS) $(LD_FLAGS) $(SYS_LIBS) -o $@

.PHONY: solana-validator test-validator bench-validator
solana-validator: $(BUILD_DIR)/solana-validator

test-validator: $(BUILD_DIR)/test_validator $(BUILD_DIR)/test_cluster_validator $(BUILD_DIR)/test_mainnet_parity $(BUILD_DIR)/test_5x_pillars $(BUILD_DIR)/solana-validator
	@echo "--- Running test_validator ($(MODE)) ---"
	@$(BUILD_DIR)/test_validator
	@echo "--- Running test_cluster_validator ($(MODE)) ---"
	@$(BUILD_DIR)/test_cluster_validator
	@echo "--- Running test_mainnet_parity ($(MODE)) ---"
	@$(BUILD_DIR)/test_mainnet_parity
	@echo "--- Running test_5x_pillars ($(MODE)) ---"
	@$(BUILD_DIR)/test_5x_pillars

bench-validator: $(BUILD_DIR)/bench_validator
	@echo "--- Running bench_validator ($(MODE)) ---"
	@$(BUILD_DIR)/bench_validator
