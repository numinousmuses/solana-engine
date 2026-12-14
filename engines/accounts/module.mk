# ==============================================================================
# engines/accounts/module.mk — Build targets for NEON SwissTable Accounts DB
# ==============================================================================

MODULES += accounts

ACCOUNTS_SRCS := \
	engines/accounts/accounts_db.cpp \
	engines/accounts/io_uring_storage.cpp
ACCOUNTS_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(ACCOUNTS_SRCS))
ACCOUNTS_LIB  := $(BUILD_DIR)/libsolana_accounts.a

$(BUILD_DIR)/engines/accounts/%.o: engines/accounts/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(ACCOUNTS_LIB): $(ACCOUNTS_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD_DIR)/test_accounts: engines/accounts/test_accounts.cpp $(ACCOUNTS_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(ACCOUNTS_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

$(BUILD_DIR)/bench_accounts: engines/accounts/bench_accounts.cpp $(ACCOUNTS_LIB) $(COMMON_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(ACCOUNTS_LIB) $(COMMON_LIB) $(LD_FLAGS) $(SYS_LIBS) -o $@

.PHONY: test-accounts bench-accounts
test-accounts: $(BUILD_DIR)/test_accounts
	@echo "--- Running test_accounts ($(MODE)) ---"
	@$(BUILD_DIR)/test_accounts

bench-accounts: $(BUILD_DIR)/bench_accounts
	@echo "--- Running bench_accounts ($(MODE)) ---"
	@$(BUILD_DIR)/bench_accounts
