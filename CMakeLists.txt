cmake_minimum_required(VERSION 3.20)
project(MemForge VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(MEMFORGE_BUILD_TESTS "Build host unit tests and dummy target" ON)
option(MEMFORGE_BUILD_IOS_DYLIB "Build single injectable MemForge.dylib for iOS arm64" OFF)
set(MEMFORGE_DYLIB_NAME "MemForge" CACHE STRING "Output dylib basename (e.g. 'libAppCoreSupport' for neutral stealth naming)")
option(MEMFORGE_USE_CAPSTONE "Enable Capstone ARM64 disassembler" OFF)
option(MEMFORGE_USE_KEYSTONE "Enable Keystone ARM64 assembler" OFF)

# MSVC: UTF-8 source/execution charset, no min/max macros from <windows.h>,
# and no deprecation noise from the CRT / Winsock APIs used in portable code.
if(MSVC)
    add_compile_options(/utf-8 /Zc:__cplusplus)
    add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS _WINSOCK_DEPRECATED_NO_WARNINGS)
endif()

include(FetchContent)
if(POLICY CMP0169)
    cmake_policy(SET CMP0169 OLD)
endif()

# 1. nlohmann/json (MIT)
FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.11.3
    GIT_SHALLOW TRUE
)
set(JSON_BuildTests OFF CACHE INTERNAL "")
FetchContent_MakeAvailable(nlohmann_json)

# 2. Lua 5.4.7 (MIT) built statically into MemForge
FetchContent_Declare(
    lua54
    GIT_REPOSITORY https://github.com/lua/lua.git
    GIT_TAG v5.4.7
    GIT_SHALLOW TRUE
)
FetchContent_GetProperties(lua54)
if(NOT lua54_POPULATED)
    FetchContent_Populate(lua54)
endif()

file(GLOB LUA_CORE_SOURCES "${lua54_SOURCE_DIR}/*.c")
list(FILTER LUA_CORE_SOURCES EXCLUDE REGEX ".*/(lua|luac|onelua|ltests)\\.c$")
add_library(lua54_static STATIC ${LUA_CORE_SOURCES})
target_include_directories(lua54_static PUBLIC "${lua54_SOURCE_DIR}")
if(UNIX AND NOT APPLE)
    target_compile_definitions(lua54_static PUBLIC LUA_USE_LINUX)
elseif(APPLE)
    target_compile_definitions(lua54_static PUBLIC LUA_USE_IOS)
endif()

# 3. sol2 (MIT) C++17 Lua bindings (main branch includes Clang 19+/22 optional<T&> fix)
FetchContent_Declare(
    sol2
    GIT_REPOSITORY https://github.com/ThePhD/sol2.git
    GIT_TAG main
    GIT_SHALLOW TRUE
)
FetchContent_GetProperties(sol2)
if(NOT sol2_POPULATED)
    FetchContent_Populate(sol2)
endif()
add_library(sol2_headers INTERFACE)
target_include_directories(sol2_headers INTERFACE "${sol2_SOURCE_DIR}/include")

# Optional Capstone / Keystone
if(MEMFORGE_USE_CAPSTONE)
    find_package(capstone QUIET)
    if(capstone_FOUND)
        add_compile_definitions(MEMFORGE_HAS_CAPSTONE=1)
    endif()
endif()
if(MEMFORGE_USE_KEYSTONE)
    find_package(keystone QUIET)
    if(keystone_FOUND)
        add_compile_definitions(MEMFORGE_HAS_KEYSTONE=1)
    endif()
endif()

# ==================== Core Static Library (UI-free) ====================
set(MEMFORGE_CORE_SOURCES
    core/common/logger.cpp
    core/common/debug_trace.cpp
    core/mem/host_memory_backend.cpp
    core/mem/memory_manager.cpp
    core/stealth/stealth_manager.cpp
    core/hook/hook_manager.cpp
    core/disasm/disasm_engine.cpp
    core/il2cpp/il2cpp_manager.cpp
    core/il2cpp/il2cpp_thread_scope.cpp
    scanner/memory_scanner.cpp
    patcher/patch_manager.cpp
    offsets/offset_manager.cpp
    scripting/lua_engine.cpp
    engines/engine_adapter.cpp
    mcp/mcp_server.cpp
    mcp/mcp_tools.cpp
)

add_library(memforge_core STATIC ${MEMFORGE_CORE_SOURCES})
target_include_directories(memforge_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(memforge_core PUBLIC nlohmann_json::nlohmann_json lua54_static sol2_headers)

if(WIN32)
    target_link_libraries(memforge_core PUBLIC ws2_32)
elseif(APPLE)
    # pthread lives in libSystem on macOS/iOS; FindThreads' try_compile is unreliable when cross-compiling for iOS.
    # engine_adapter.cpp enumerates classes via the Objective-C runtime (objc_getClassList / class_getName).
    target_link_libraries(memforge_core PUBLIC objc)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(memforge_core PUBLIC Threads::Threads)
endif()

# ==================== iOS arm64 Deliverable: MemForge.dylib ====================
if(MEMFORGE_BUILD_IOS_DYLIB OR IOS)
    enable_language(OBJCXX)
    enable_language(Swift)
    set(MEMFORGE_IOS_SOURCES
        core/stealth/ios_stealth_hooks.mm
        core/mem/darwin_mach_backend.mm
        core/hook/titanox_adapter.mm
        core/il2cpp/ios_il2cpp_bridge.mm
        bridge/MemForgeBridge.mm
        ui/MemForgeOverlay.swift
    )

    # Compile fishhook directly from third_party/titanox if present
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/titanox/libtitanox/fishhook/fishhook.c")
        list(APPEND MEMFORGE_IOS_SOURCES third_party/titanox/libtitanox/fishhook/fishhook.c)
    endif()

    add_library(MemForge SHARED ${MEMFORGE_IOS_SOURCES})
    set_target_properties(MemForge PROPERTIES
        PREFIX ""
        OUTPUT_NAME "${MEMFORGE_DYLIB_NAME}"
        SUFFIX ".dylib"
        INSTALL_NAME_DIR "@executable_path/Frameworks"
        MACOSX_RPATH ON
        XCODE_ATTRIBUTE_ENABLE_BITCODE "NO"
        XCODE_ATTRIBUTE_DEAD_CODE_STRIPPING "NO"
        XCODE_ATTRIBUTE_IPHONEOS_DEPLOYMENT_TARGET "15.0"
        XCODE_ATTRIBUTE_SWIFT_VERSION "5.0"
        XCODE_ATTRIBUTE_CLANG_ENABLE_MODULES "YES"
        XCODE_ATTRIBUTE_CLANG_ENABLE_OBJC_ARC "YES"
        XCODE_ATTRIBUTE_CODE_SIGNING_ALLOWED "NO"
        XCODE_ATTRIBUTE_CODE_SIGNING_REQUIRED "NO"
        XCODE_ATTRIBUTE_SWIFT_OBJC_BRIDGING_HEADER "${CMAKE_CURRENT_SOURCE_DIR}/bridge/MemForge-Bridging-Header.h"
    )
    target_include_directories(MemForge PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party"
    )
    # ARC for Objective-C++ is enabled through the Xcode build setting above (CLANG_ENABLE_OBJC_ARC);
    # $<COMPILE_LANGUAGE:...> is not usable in multi-language targets with the Xcode generator.
    if(NOT CMAKE_GENERATOR STREQUAL "Xcode")
        target_compile_options(MemForge PRIVATE $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>)
    endif()
    target_link_libraries(MemForge PRIVATE
        memforge_core
        "-framework Foundation"
        "-framework UIKit"
        "-framework QuartzCore"
        "-framework CoreGraphics"
        "-framework SwiftUI"
    )
endif()

# ==================== Host Dummy App & Unit Tests ====================
if(MEMFORGE_BUILD_TESTS AND NOT IOS)
    add_library(memforge_dummy_lib STATIC
        tests/dummy_app/host/dummy_game.cpp
    )
    target_include_directories(memforge_dummy_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(memforge_dummy_lib PUBLIC memforge_core)

    add_executable(memforge_dummy_host tests/dummy_app/host/main_host.cpp)
    target_link_libraries(memforge_dummy_host PRIVATE memforge_core memforge_dummy_lib)

    add_executable(memforge_tests tests/unit/test_memforge.cpp)
    target_link_libraries(memforge_tests PRIVATE memforge_core memforge_dummy_lib)

    enable_testing()
    add_test(NAME MemForgeUnitTests COMMAND memforge_tests)
endif()
