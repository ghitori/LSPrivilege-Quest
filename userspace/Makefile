API ?= 35

# Auto-detect NDK (override via NDK_ROOT / ANDROID_NDK_HOME or python3 build.py)
ifeq ($(OS),Windows_NT)
  NDK_ROOT ?= $(subst \,/,$(firstword $(wildcard \
    $(subst \,/,$(ANDROID_NDK_HOME)) \
    $(subst \,/,$(ANDROID_NDK_ROOT)) \
    $(subst \,/,$(LOCALAPPDATA))/Android/Sdk/ndk/* \
    $(subst \,/,$(ANDROID_HOME))/ndk/*)))
  override NDK_ROOT := $(subst \,/,$(NDK_ROOT))
  PREBUILT := windows-x86_64
  NDK_CC := $(NDK_ROOT)/toolchains/llvm/prebuilt/$(PREBUILT)/bin/aarch64-linux-android$(API)-clang.cmd
  NDK_CXX := $(NDK_ROOT)/toolchains/llvm/prebuilt/$(PREBUILT)/bin/aarch64-linux-android$(API)-clang++.cmd
else
  NDK_ROOT ?= $(or $(ANDROID_NDK_HOME),$(ANDROID_NDK_ROOT))
  UNAME_S := $(shell uname -s)
  PREBUILT := $(if $(filter Darwin,$(UNAME_S)),darwin-x86_64,linux-x86_64)
  NDK_CC := $(NDK_ROOT)/toolchains/llvm/prebuilt/$(PREBUILT)/bin/aarch64-linux-android$(API)-clang
  NDK_CXX := $(NDK_ROOT)/toolchains/llvm/prebuilt/$(PREBUILT)/bin/aarch64-linux-android$(API)-clang++
endif

CXX_SRCS := \
  core/main.cpp \
  core/profile/entry.cpp \
  core/profile/binary.cpp \
  core/support/bytes.cpp \
  core/support/run_state.cpp \
  core/support/native_resource.cpp \
  core/platform/fs.cpp \
  core/platform/io.cpp \
  core/platform/proc.cpp \
  core/platform/selinux.cpp \
  core/session/runtime_config.cpp \
  core/session/exploit_session.cpp \
  core/session/root_preflight.cpp \
  core/session/backend/cve_2026_143466_backend.cpp \
  core/session/backend/dirty_frag_backend.cpp

C_SRCS := \
  core/session/backend/cve_2026_143466/engine.c \
  core/session/backend/dirty_frag/engine.c \
  core/session/backend/dirty_frag/elf_parser.c

ASM_SRCS := \
  core/session/backend/dirty_frag/libcxx.S

# Generated output stays in the repository-root build/ directory; this Makefile
# lives in userspace/ and is expected to run from there (`make -C userspace ...`).
BUILD_ROOT ?= ../build
NATIVE_BUILD_DIR := $(BUILD_ROOT)/native
OBJS := $(patsubst %.cpp,$(NATIVE_BUILD_DIR)/%.o,$(CXX_SRCS)) \
  $(patsubst %.c,$(NATIVE_BUILD_DIR)/%.o,$(C_SRCS)) \
  $(patsubst %.S,$(NATIVE_BUILD_DIR)/%.o,$(ASM_SRCS))

# Native interface and target headers (up to 4 levels deep) trigger a rebuild.
HDRS := $(wildcard core/*.h core/*.hpp core/*/*.h core/*/*.hpp core/*/*/*.h core/*/*/*.hpp core/*/*/*/*.h core/*/*/*/*.hpp)

CXXFLAGS := -O2 -flto -Wall -Wextra -Wconversion -Wsign-conversion \
  -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function \
  -Icore -std=c++23 -fno-rtti
CFLAGS := -O2 -flto -std=gnu11 -Wall -Wextra -Wno-unused-parameter \
  -Wno-unused-function -Wno-sign-compare -Icore -Icore/session/backend/dirty_frag
ASMFLAGS := -Icore/session/backend/dirty_frag
LDFLAGS := -fPIE -pie -pthread -flto -static-libstdc++

HOST_CXX ?= c++
HOST_CXXFLAGS := -std=c++23 -fno-rtti -Wall -Wextra -Wconversion -Wsign-conversion
# The size-stripping link flag is spelled differently per linker: Darwin's ld
# uses -dead_strip, while GNU ld on a Linux host rejects it and needs
# --gc-sections instead. Keep each spelling in its own variable so the commas
# inside the flags are not parsed as $(if ...) argument separators.
HOST_LD_GC_DARWIN := -Wl,-dead_strip
HOST_LD_GC_ELF := -Wl,--gc-sections
HOST_LD_GC := $(if $(filter Darwin,$(shell uname -s)),$(HOST_LD_GC_DARWIN),$(HOST_LD_GC_ELF))
HOST_BUILD_DIR := $(BUILD_ROOT)/host-test

# Every generated artifact stays under build/ so nothing lands in the repo root.
LSPRIVILEGE_BIN := $(NATIVE_BUILD_DIR)/lsprivilege

.PHONY: all lsprivilege clean

all: lsprivilege

lsprivilege: $(LSPRIVILEGE_BIN)

$(LSPRIVILEGE_BIN): $(OBJS) Makefile
	@echo "Using NDK C++ compiler/linker: $(NDK_CXX)"
	@mkdir -p $(dir $@)
	$(NDK_CXX) $(OBJS) $(LDFLAGS) -o $@

$(NATIVE_BUILD_DIR)/%.o: %.cpp $(HDRS)
	@mkdir -p $(dir $@)
	$(NDK_CXX) $(CXXFLAGS) -c $< -o $@

$(NATIVE_BUILD_DIR)/%.o: %.c $(HDRS)
	@mkdir -p $(dir $@)
	$(NDK_CC) $(CFLAGS) -c $< -o $@

$(NATIVE_BUILD_DIR)/%.o: %.S Makefile
	@mkdir -p $(dir $@)
	$(NDK_CC) $(ASMFLAGS) -c $< -o $@

.PHONY: native-host-tests host-attack-dataflow-test lint-tidy

NATIVE_HOST_TESTS := \
  route_catalog_test component_catalog_test backend_contract_test route_policy_test \
  profile_test profile_binary_test runtime_time_test runtime_paths_test \
  run_state_test native_resource_test path_test range_bytes_test \
  fs_io_test poll_test selinux_test proc_test session_layout_test

native-host-tests: $(addprefix $(HOST_BUILD_DIR)/,$(NATIVE_HOST_TESTS))
	@status=0; for test in $^; do $$test || status=1; done; exit $$status

$(addprefix $(HOST_BUILD_DIR)/,$(NATIVE_HOST_TESTS)): $(HDRS)

$(HOST_BUILD_DIR)/%: core/tests/%.cpp $(HDRS)
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore $< -o $@

$(HOST_BUILD_DIR)/profile_binary_test: core/tests/profile_binary_test.cpp \
  core/profile/binary.cpp core/support/bytes.cpp $(HDRS)
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore core/tests/profile_binary_test.cpp \
	  core/profile/binary.cpp core/support/bytes.cpp -o $@

$(HOST_BUILD_DIR)/run_state_test: core/tests/run_state_test.cpp \
  core/support/run_state.cpp $(HDRS)
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore core/tests/run_state_test.cpp \
	  core/support/run_state.cpp -o $@

$(HOST_BUILD_DIR)/native_resource_test: core/tests/native_resource_test.cpp \
  core/support/native_resource.cpp $(HDRS)
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -pthread -Icore core/tests/native_resource_test.cpp \
	  core/support/native_resource.cpp -o $@

$(HOST_BUILD_DIR)/fs_io_test: core/tests/fs_io_test.cpp \
  core/platform/fs.cpp core/platform/io.cpp core/support/native_resource.cpp $(HDRS)
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore core/tests/fs_io_test.cpp \
	  core/platform/fs.cpp core/platform/io.cpp core/support/native_resource.cpp -o $@

$(HOST_BUILD_DIR)/selinux_test: core/tests/selinux_test.cpp \
  core/platform/selinux.cpp core/support/native_resource.cpp $(HDRS)
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore core/tests/selinux_test.cpp \
	  core/platform/selinux.cpp core/support/native_resource.cpp -o $@

$(HOST_BUILD_DIR)/proc_test: core/tests/proc_test.cpp core/platform/proc.cpp $(HDRS)
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore core/tests/proc_test.cpp core/platform/proc.cpp -o $@

$(HOST_BUILD_DIR)/session_layout_test: core/tests/session_layout_test.cpp \
  core/session/exploit_session.cpp $(HDRS)
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore core/tests/session_layout_test.cpp \
	  core/session/exploit_session.cpp -o $@

host-attack-dataflow-test: $(HOST_BUILD_DIR)/host_attack_dataflow_test
	$(HOST_BUILD_DIR)/host_attack_dataflow_test

HOST_DATAFLOW_SOURCES := \
  core/tests/host/backend_dataflow_test.cpp \
  core/tests/host/engine_stub.cpp \
  core/session/exploit_session.cpp \
  core/session/root_preflight.cpp \
  core/session/backend/cve_2026_143466_backend.cpp \
  core/session/backend/dirty_frag_backend.cpp

$(HOST_BUILD_DIR)/host_attack_dataflow_test: $(HOST_DATAFLOW_SOURCES) $(HDRS)
	@mkdir -p $(HOST_BUILD_DIR)
	$(HOST_CXX) $(HOST_CXXFLAGS) -Icore $(HOST_DATAFLOW_SOURCES) -o $@

lint-tidy:
	@test -n "$(NDK_ROOT)" || { echo "NDK_ROOT is not set"; exit 1; }
	@status=0; for f in $(CXX_SRCS); do \
	  $(NDK_ROOT)/toolchains/llvm/prebuilt/$(PREBUILT)/bin/clang-tidy "$$f" \
	    --warnings-as-errors='*' -- -std=c++23 -fno-rtti -Icore \
	    --target=aarch64-linux-android$(API) \
	    --sysroot=$(NDK_ROOT)/toolchains/llvm/prebuilt/$(PREBUILT)/sysroot || status=1; \
	done; exit $$status
