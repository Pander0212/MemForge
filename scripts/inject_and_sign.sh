#!/usr/bin/env bash
set -euo pipefail

# Injects MemForge.dylib into a decrypted iOS .ipa and re-signs it for sideloading.
# Supports Section 3h Stealth Injection:
#   - Weg A (--mode framework, default if Frameworks/*.framework exists):
#       Attaches LC_LOAD_DYLIB to an already-loaded embedded framework (e.g. UnityFramework)
#       so the Main Executable remains 100% byte-identical and preserves its file hash!
#   - Weg B (--mode executable --backup-orig):
#       Patches Main Executable and stores an unmodified copy as .orig_exec_backup inside the
#       bundle so MemForge's early constructor(101) open/read/stat/mmap hooks return original bytes.
#   - Neutral Filename (--neutral-name libAppCoreSupport.dylib):
#       Avoids suspicious names ("memforge", "igamegod", "substrate") inside Frameworks/.
#
# Usage:
#   ./scripts/inject_and_sign.sh <input.ipa> <MemForge.dylib> <output.ipa> \
#       [--mode framework|executable] [--target-framework UnityFramework] \
#       [--neutral-name libAppCoreSupport.dylib] [--backup-orig] [--sign-id -]

if [[ $# -lt 3 ]]; then
    echo "Usage: $0 <input.ipa> <MemForge.dylib> <output.ipa> [options]"
    echo "Options:"
    echo "  --mode framework|executable    Weg A (framework, keeps main binary hash intact) or executable"
    echo "  --target-framework <Name>      Specific framework under Frameworks/ (default: UnityFramework or first found)"
    echo "  --neutral-name <file.dylib>    Neutral dylib filename inside Frameworks/ (default: libAppCoreSupport.dylib)"
    echo "  --backup-orig                  Save unmodified copy of patched binary for Weg B shadow reads"
    echo "  --sign-id <identity>           codesign identity (default: '-' ad-hoc)"
    exit 1
fi

INPUT_IPA="$(realpath "$1")"
DYLIB_PATH="$(realpath "$2")"
OUTPUT_IPA="$3"
shift 3

MODE="auto"
TARGET_FW=""
NEUTRAL_NAME="libAppCoreSupport.dylib"
BACKUP_ORIG=0
SIGN_ID="-"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode) MODE="$2"; shift 2 ;;
        --target-framework) TARGET_FW="$2"; shift 2 ;;
        --neutral-name) NEUTRAL_NAME="$2"; shift 2 ;;
        --backup-orig) BACKUP_ORIG=1; shift ;;
        --sign-id) SIGN_ID="$2"; shift 2 ;;
        *) SIGN_ID="$1"; shift ;;
    esac
done

if [[ ! -f "${INPUT_IPA}" ]]; then
    echo "[ERROR] Input IPA not found: ${INPUT_IPA}" >&2; exit 1
fi
if [[ ! -f "${DYLIB_PATH}" ]]; then
    echo "[ERROR] Dylib not found: ${DYLIB_PATH}" >&2; exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

echo "[1/5] Unpacking IPA..."
unzip -q "${INPUT_IPA}" -d "${WORK_DIR}"

APP_DIR="$(find "${WORK_DIR}/Payload" -maxdepth 1 -name "*.app" -type d | head -n 1)"
if [[ -z "${APP_DIR}" ]]; then
    echo "[ERROR] No .app bundle found inside Payload/" >&2; exit 1
fi

if command -v /usr/libexec/PlistBuddy >/dev/null 2>&1; then
    EXEC_NAME="$(/usr/libexec/PlistBuddy -c "Print :CFBundleExecutable" "${APP_DIR}/Info.plist")"
else
    EXEC_NAME="$(python3 -c "import plistlib,sys; print(plistlib.load(open(sys.argv[1],'rb'))['CFBundleExecutable'])" "${APP_DIR}/Info.plist")"
fi
MAIN_BIN="${APP_DIR}/${EXEC_NAME}"

# Determine injection target binary (Weg A: embedded framework vs Main Executable)
PATCH_TARGET="${MAIN_BIN}"
ACTUAL_MODE="executable"

find_framework_bin() {
    local fw_dir="${APP_DIR}/Frameworks"
    [[ -d "${fw_dir}" ]] || return 1
    if [[ -n "${TARGET_FW}" && -f "${fw_dir}/${TARGET_FW}.framework/${TARGET_FW}" ]]; then
        echo "${fw_dir}/${TARGET_FW}.framework/${TARGET_FW}"
        return 0
    fi
    if [[ -f "${fw_dir}/UnityFramework.framework/UnityFramework" ]]; then
        echo "${fw_dir}/UnityFramework.framework/UnityFramework"
        return 0
    fi
    local first_fw
    first_fw="$(find "${fw_dir}" -maxdepth 1 -name "*.framework" -type d | head -n 1 || true)"
    if [[ -n "${first_fw}" ]]; then
        local base
        base="$(basename "${first_fw}" .framework)"
        if [[ -f "${first_fw}/${base}" ]]; then
            echo "${first_fw}/${base}"
            return 0
        fi
    fi
    return 1
}

if [[ "${MODE}" == "framework" || "${MODE}" == "auto" ]]; then
    if FW_BIN="$(find_framework_bin)"; then
        PATCH_TARGET="${FW_BIN}"
        ACTUAL_MODE="framework"
    elif [[ "${MODE}" == "framework" ]]; then
        echo "[ERROR] --mode framework requested, but no embedded framework found under Frameworks/." >&2
        exit 1
    fi
fi

echo "      App: $(basename "${APP_DIR}") | Injection mode: ${ACTUAL_MODE} | Target: ${PATCH_TARGET#${APP_DIR}/}"
if [[ "${ACTUAL_MODE}" == "framework" ]]; then
    echo "      [Weg A] Main executable '${EXEC_NAME}' remains 100% unmodified (file hash intact)!"
fi

echo "[2/5] Installing dylib under neutral name: Frameworks/${NEUTRAL_NAME}..."
mkdir -p "${APP_DIR}/Frameworks"
DEST_DYLIB="${APP_DIR}/Frameworks/${NEUTRAL_NAME}"
cp "${DYLIB_PATH}" "${DEST_DYLIB}"

if command -v install_name_tool >/dev/null 2>&1; then
    install_name_tool -id "@executable_path/Frameworks/${NEUTRAL_NAME}" "${DEST_DYLIB}"
fi

if [[ "${BACKUP_ORIG}" -eq 1 ]]; then
    echo "      [Weg B] Saving unmodified original binary backup (.orig_exec_backup)..."
    cp "${PATCH_TARGET}" "${APP_DIR}/.orig_exec_backup"
fi

echo "[3/5] Injecting LC_LOAD_DYLIB into ${PATCH_TARGET#${APP_DIR}/}..."
LOAD_PATH="@executable_path/Frameworks/${NEUTRAL_NAME}"
if command -v insert_dylib >/dev/null 2>&1; then
    insert_dylib --strip-codesig --inplace "${LOAD_PATH}" "${PATCH_TARGET}" "${PATCH_TARGET}"
elif command -v optool >/dev/null 2>&1; then
    optool install -c load -p "${LOAD_PATH}" -t "${PATCH_TARGET}"
else
    echo "[ERROR] Neither insert_dylib nor optool found in PATH." >&2
    exit 1
fi

# Enable Files app ("Dateien") & iTunes/Finder File Sharing so Documents/memforge_debug.log is visible on-device
if command -v /usr/libexec/PlistBuddy >/dev/null 2>&1; then
    /usr/libexec/PlistBuddy -c "Delete :UIFileSharingEnabled" "${APP_DIR}/Info.plist" >/dev/null 2>&1 || true
    /usr/libexec/PlistBuddy -c "Add :UIFileSharingEnabled bool true" "${APP_DIR}/Info.plist" >/dev/null 2>&1 || true
    /usr/libexec/PlistBuddy -c "Delete :LSSupportsOpeningDocumentsInPlace" "${APP_DIR}/Info.plist" >/dev/null 2>&1 || true
    /usr/libexec/PlistBuddy -c "Add :LSSupportsOpeningDocumentsInPlace bool true" "${APP_DIR}/Info.plist" >/dev/null 2>&1 || true
elif command -v python3 >/dev/null 2>&1; then
    python3 - "${APP_DIR}/Info.plist" <<'PY'
import plistlib, sys
p = sys.argv[1]
with open(p, 'rb') as f:
    d = plistlib.load(f)
d['UIFileSharingEnabled'] = True
d['LSSupportsOpeningDocumentsInPlace'] = True
with open(p, 'wb') as f:
    plistlib.dump(d, f)
PY
fi

echo "[4/5] Re-signing frameworks and bundle (identity: ${SIGN_ID})..."
if command -v codesign >/dev/null 2>&1; then
    codesign -f -s "${SIGN_ID}" "${DEST_DYLIB}"
    if [[ "${ACTUAL_MODE}" == "framework" ]]; then
        codesign -f -s "${SIGN_ID}" "$(dirname "${PATCH_TARGET}")"
    fi
    codesign -f -s "${SIGN_ID}" --preserve-metadata=entitlements "${APP_DIR}" || \
        codesign -f -s "${SIGN_ID}" "${APP_DIR}"
elif command -v ldid >/dev/null 2>&1; then
    ldid -S "${DEST_DYLIB}"
    ldid -S "${PATCH_TARGET}"
else
    echo "[WARN] Neither codesign nor ldid found; Sideloadly/AltStore/ESign will sign during install."
fi

echo "[5/5] Repacking IPA -> ${OUTPUT_IPA}..."
OUT_ABS="$(python3 -c "import os,sys; print(os.path.abspath(sys.argv[1]))" "${OUTPUT_IPA}")"
(cd "${WORK_DIR}" && zip -qr "${OUT_ABS}" Payload)
echo "[MemForge] Done! Sideloadable IPA created at: ${OUT_ABS}"
