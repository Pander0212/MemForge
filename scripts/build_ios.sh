#!/usr/bin/env bash
set -euo pipefail

# Builds single injectable MemForge.dylib (or neutral stealth name) on macOS with Xcode + CMake.
# Usage: ./scripts/build_ios.sh [Release|Debug] [DylibBaseName]
# Example (stealth neutral name): ./scripts/build_ios.sh Release libAppCoreSupport

BUILD_TYPE="${1:-Release}"
DYLIB_NAME="${2:-MemForge}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build-ios"
DIST_DIR="${ROOT_DIR}/dist"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "[ERROR] iOS arm64 Xcode build requires macOS (or use Theos in WSL/Linux with 'make')." >&2
    exit 1
fi

SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"
echo "[MemForge] Building ${DYLIB_NAME}.dylib (arm64, ${BUILD_TYPE}) with SDK: ${SDK_PATH}"

cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" -G Xcode \
    -DCMAKE_SYSTEM_NAME=iOS \
    -DCMAKE_OSX_ARCHITECTURES=arm64 \
    -DCMAKE_OSX_DEPLOYMENT_TARGET=15.0 \
    -DCMAKE_OSX_SYSROOT="${SDK_PATH}" \
    -DMEMFORGE_BUILD_IOS_DYLIB=ON \
    -DMEMFORGE_DYLIB_NAME="${DYLIB_NAME}" \
    -DMEMFORGE_BUILD_TESTS=OFF

cmake --build "${BUILD_DIR}" --config "${BUILD_TYPE}" --target MemForge -- \
    CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO

mkdir -p "${DIST_DIR}"
DYLIB_PATH="$(find "${BUILD_DIR}" -name "${DYLIB_NAME}.dylib" -type f | head -n 1)"
if [[ -z "${DYLIB_PATH}" ]]; then
    echo "[ERROR] ${DYLIB_NAME}.dylib not found in ${BUILD_DIR}" >&2
    exit 1
fi

cp "${DYLIB_PATH}" "${DIST_DIR}/${DYLIB_NAME}.dylib"
install_name_tool -id "@executable_path/Frameworks/${DYLIB_NAME}.dylib" "${DIST_DIR}/${DYLIB_NAME}.dylib"

echo "[MemForge] Success! Deliverable: ${DIST_DIR}/${DYLIB_NAME}.dylib"
file "${DIST_DIR}/${DYLIB_NAME}.dylib"
otool -L "${DIST_DIR}/${DYLIB_NAME}.dylib"
