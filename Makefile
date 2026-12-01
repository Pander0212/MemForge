# Theos Makefile for building MemForge.dylib (arm64 jailed iOS)
# Usage:
#   export THEOS=~/theos && make FINALPACKAGE=1
#   Neutral stealth filename: make FINALPACKAGE=1 DYLIB_NAME=libAppCoreSupport
# Output: dist/$(DYLIB_NAME).dylib

ARCHS = arm64
TARGET = iphone:clang:latest:15.0
DYLIB_NAME ?= MemForge

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = $(DYLIB_NAME)

$(DYLIB_NAME)_FILES = \
    core/stealth/ios_stealth_hooks.mm \
    core/stealth/stealth_manager.cpp \
    core/common/logger.cpp \
    core/common/debug_trace.cpp \
    core/mem/host_memory_backend.cpp \
    core/mem/memory_manager.cpp \
    core/mem/darwin_mach_backend.mm \
    core/hook/hook_manager.cpp \
    core/hook/titanox_adapter.mm \
    core/disasm/disasm_engine.cpp \
    core/il2cpp/il2cpp_manager.cpp \
    core/il2cpp/il2cpp_thread_scope.cpp \
    core/il2cpp/ios_il2cpp_bridge.mm \
    scanner/memory_scanner.cpp \
    patcher/patch_manager.cpp \
    offsets/offset_manager.cpp \
    scripting/lua_engine.cpp \
    engines/engine_adapter.cpp \
    mcp/mcp_server.cpp \
    mcp/mcp_tools.cpp \
    bridge/MemForgeBridge.mm \
    ui/MemForgeOverlay.swift \
    third_party/titanox/libtitanox/fishhook/fishhook.c \
    $(wildcard third_party/lua54/*.c)

$(DYLIB_NAME)_CCFLAGS = -std=c++17 -I. -Ithird_party -Ithird_party/nlohmann_json/include -Ithird_party/sol2/include -Ithird_party/lua54 -DLUA_USE_IOS
$(DYLIB_NAME)_CFLAGS  = -fobjc-arc -I. -Ithird_party -Ithird_party/lua54 -DLUA_USE_IOS
$(DYLIB_NAME)_FRAMEWORKS = Foundation UIKit QuartzCore CoreGraphics SwiftUI
$(DYLIB_NAME)_INSTALL_PATH = @executable_path/Frameworks

# Optional: link prebuilt libtitanox.dylib if present in $(THEOS)/lib
ifneq ($(wildcard $(THEOS)/lib/libtitanox.dylib),)
$(DYLIB_NAME)_LDFLAGS += -L$(THEOS)/lib -ltitanox -Wl,-rpath,@executable_path/Frameworks
endif

include $(THEOS_MAKE_PATH)/library.mk

after-all::
	@mkdir -p dist
	@cp $(THEOS_OBJ_DIR)/$(DYLIB_NAME).dylib dist/$(DYLIB_NAME).dylib
	@echo "[MemForge] Built single injectable dylib: dist/$(DYLIB_NAME).dylib"
