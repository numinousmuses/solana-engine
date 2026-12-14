# ==============================================================================
# engines/networking/module.mk — Build targets for Networking & QUIC Engine
# ==============================================================================

MODULES += networking

NETWORKING_SRCS := \
	engines/networking/networking_engine.cpp \
	engines/networking/af_xdp.cpp \
	engines/networking/quic_tls.cpp
NETWORKING_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(NETWORKING_SRCS))
NETWORKING_LIB  := $(BUILD_DIR)/libsolana_networking.a

$(BUILD_DIR)/engines/networking/%.o: engines/networking/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(NETWORKING_LIB): $(NETWORKING_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/test_networking: engines/networking/test_networking.cpp $(NETWORKING_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(NETWORKING_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/bench_networking: engines/networking/bench_networking.cpp $(NETWORKING_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(NETWORKING_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

.PHONY: test-networking bench-networking
test-networking: $(BUILD_DIR)/test_networking
	@echo "--- Running test_networking ($(MODE)) ---"
	@$(BUILD_DIR)/test_networking

bench-networking: $(BUILD_DIR)/bench_networking
	@echo "--- Running bench_networking ($(MODE)) ---"
	@$(BUILD_DIR)/bench_networking
