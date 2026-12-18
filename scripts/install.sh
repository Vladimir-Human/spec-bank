#!/usr/bin/env bash
# SpecBank Linux x64 release installer — fail-closed SHA-256, inventory, ownership & rollback verified.
# Requires Bash >= 4.4, GNU find, GNU tar, timeout, and flock (standard on Linux x86_64).
#
# Usage:
#   ./scripts/install.sh [--version v0.2.1] [--prefix ~/.local/specbank]
#
# Security guarantees:
#   - Requires zero root/sudo privileges (installs into a dedicated user-owned prefix).
#   - Refuses non-empty directories that lack a valid `.specbank-install.json` ownership marker BEFORE downloading.
#   - Refuses upgrade collisions with any existing entry not owned by the previous marker BEFORE moving anything.
#   - Validates canonical prefix, rejects parent ('..') segments and symlinks across the entire ancestor chain.
#   - Downloads SHA256SUMS.txt (<= 64 KiB) and release archive (<= 128 MiB) over HTTPS (TLS 1.2+)
#     with stream size caps and sanitized URL logs (scheme + host + path only; no query/fragment).
#   - Verifies SHA-256 digest fail-closed BEFORE inspecting or extracting archive.
#     (Note: SHA256SUMS.txt comes from the same GitHub Release; for independent publisher provenance,
#     verify the release attestation with `gh attestation verify`.)
#   - Rejects path traversal, absolute paths, symlinks, hardlinks, special files, duplicate paths,
#     missing inventory files, entry-count bombs (> 512 entries), and expanded size bombs (> 256 MiB total).
#   - Serializes concurrent installs with a process-scoped advisory `flock` lock file (`.specbank-install.lock`),
#     bounds `--version` probes by wall time and output bytes before and after activation, writes a recoverable
#     `.specbank-install.txn` record around the swap, backs up prior owned entries to a random `.specbank-prev.*`
#     directory, and rolls back automatically on swap failure or handled termination signals (INT/TERM/HUP).
#     If terminated abruptly (SIGKILL) mid-swap, `.specbank-install.txn` blocks subsequent runs
#     fail-closed until manual recovery from the recorded backup directory (best-effort `sync` is called
#     around transaction boundaries; hardware power-loss ordering depends on the underlying filesystem).
#     Preserves `<prefix>/state/`.

set -euo pipefail
shopt -s inherit_errexit 2>/dev/null || true

readonly REPO_OWNER="Vladimir-Human"
readonly REPO_NAME="spec-bank"
readonly REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}"
readonly TARGET_TRIPLE="x86_64-unknown-linux-gnu"

# Independent size, entry & probe ceilings (I06)
readonly MAX_CHECKSUMS_BYTES=65536           # 64 KiB
readonly MAX_ARCHIVE_BYTES=134217728         # 128 MiB compressed
readonly MAX_ARCHIVE_ENTRIES=512
readonly MAX_MEMBER_BYTES=134217728          # 128 MiB per member
readonly MAX_UNCOMPRESSED_BYTES=268435456    # 256 MiB cumulative extracted
readonly MAX_GZIP_STREAM_BYTES=269484032     # 256 MiB + 1 MiB tar header overhead (gzip-bomb ceiling)
readonly MAX_METADATA_LIST_BYTES=524288      # 512 KiB listing ceiling
readonly MAX_MARKER_BYTES=16384              # 16 KiB ownership marker
readonly MAX_VERSION_OUTPUT_BYTES=4096       # 4 KiB version probe output cap
VERSION_PROBE_TIMEOUT_SECS=15                # 15s wall deadline for --version probes
ARCHIVE_OP_TIMEOUT_SECS=120                  # 120s wall deadline for gzip/tar stages

readonly MARKER_FILE_NAME=".specbank-install.json"
readonly LOCK_FILE_NAME=".specbank-install.lock"
readonly TXN_FILE_NAME=".specbank-install.txn"

# Strict GitHub release-tag grammar: SemVer vMAJOR.MINOR.PATCH[-PRERELEASE] (no leading zeroes, no +build) (I10)
readonly STRICT_TAG_REGEX='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$'

readonly -a MANAGED_ITEMS=(
    "bin"
    "lib"
    "include"
    "sdk"
    "pilots"
    "fixtures"
    "LICENSE"
    "THIRD_PARTY_NOTICES.md"
    "README.md"
)

# Supported schemaVersion=1 managed top-level inventory
readonly -a SUPPORTED_V1_MANAGED_ITEMS=(
    "bin"
    "lib"
    "include"
    "sdk"
    "pilots"
    "fixtures"
    "LICENSE"
    "THIRD_PARTY_NOTICES.md"
    "README.md"
)

# Full required release payload inventory matching .github/workflows/release.yml (I03)
readonly -a REQUIRED_PAYLOAD_FILES=(
    "bin/specbank"
    "lib/libspecbank_ffi.so"
    "include/specbank_embed.h"
    "include/slot_abi.h"
    "sdk/python/specbank/__init__.py"
    "sdk/python/specbank/client.py"
    "sdk/python/specbank/_ffi.py"
    "sdk/python/specbank/_wire.py"
    "sdk/python/pyproject.toml"
    "sdk/node/specbank.mjs"
    "sdk/node/package.json"
    "pilots/ru-price-normalizer/spec.json"
    "pilots/ru-text-hygiene/spec.json"
    "pilots/swm-frame-codec/spec.json"
    "fixtures/evil/mem_grow.wat"
    "LICENSE"
    "THIRD_PARTY_NOTICES.md"
    "README.md"
)

VERSION="${SPECBANK_VERSION:-}"
PREFIX="${SPECBANK_PREFIX:-}"
VERSION_EXPLICIT=0
PREFIX_EXPLICIT=0

TMP_DIR=""
STAGE_IN_PREFIX=""
BACKUP_IN_PREFIX=""
LOCK_FILE=""
LOCK_FD=""
TXN_FILE=""
CREATED_PREFIX_PATH=""
INSTALLED_VERSION=""

# Active transaction state accessible to EXIT / INT / TERM / HUP handlers
TXN_ACTIVE=0
TXN_COMMITTED=0
TXN_ROLLBACK_STATE="idle"
TXN_PENDING_BACKUP=""
TXN_PENDING_ACTIVATE=""
TXN_PREFIX=""
TXN_BACKED_UP=()
TXN_ACTIVATED=()
ROLLBACK_ERRORS=()
CLEANUP_WARNINGS=()
HANDLED_SIGNAL=""

usage() {
    cat <<'EOF'
SpecBank release installer (Linux x86_64)

Usage:
  install.sh [OPTIONS]

Options:
  --version <tag>   Release tag to install (e.g. v0.2.1). Defaults to latest GitHub release.
  --prefix <dir>    Dedicated installation directory (default: ~/.local/specbank).
  -h, --help        Show this help message and exit.

Environment overrides (CLI flags take precedence):
  SPECBANK_VERSION  Same as --version
  SPECBANK_PREFIX   Same as --prefix
EOF
}

die() {
    printf 'specbank-install: error: %s\n' "$*" >&2
    exit 1
}

warn() {
    printf 'specbank-install: warning: %s\n' "$*" >&2
}

info() {
    printf 'specbank-install: %s\n' "$*"
}

sh_quote() {
    printf '%q' "$1"
}

sanitize_url() {
    local raw="$1"
    local stripped="${raw%%\?*}"
    stripped="${stripped%%#*}"
    if [[ "${stripped}" =~ ^([A-Za-z][A-Za-z0-9+.-]*://)[^/@]+@(.+)$ ]]; then
        stripped="${BASH_REMATCH[1]}${BASH_REMATCH[2]}"
    fi
    printf '%s' "${stripped}"
}

release_prefix_lock() {
    local record_warnings="${1:-0}"
    if [[ -n "${LOCK_FD}" ]]; then
        if [[ -n "${LOCK_FILE}" && -f "${LOCK_FILE}" && ! -L "${LOCK_FILE}" ]]; then
            local same_inode=1
            if [[ -e "/proc/self/fd/${LOCK_FD}" ]]; then
                if ! [[ "${LOCK_FILE}" -ef "/proc/self/fd/${LOCK_FD}" ]]; then
                    same_inode=0
                fi
            fi
            if [[ "${same_inode}" -eq 1 ]]; then
                if ! rm -f -- "${LOCK_FILE}" 2>/dev/null; then
                    if [[ "${record_warnings}" -eq 1 ]]; then
                        CLEANUP_WARNINGS+=("could not remove lock file '${LOCK_FILE}'")
                    fi
                fi
            fi
        fi
        { exec {LOCK_FD}>&-; } 2>/dev/null || true
        LOCK_FD=""
        LOCK_FILE=""
    fi
}

# Performs verified rollback of an active uncommitted swap.
# Defers INT/TERM/HUP on every entry path, tracks running/verified/incomplete state, and populates ROLLBACK_ERRORS.
# Returns 0 only when every restored entry and empty backup directory are verified; returns 1 otherwise.
rollback_swap() {
    trap '' INT TERM HUP
    if [[ "${TXN_ROLLBACK_STATE}" == "verified" ]]; then
        return 0
    fi
    if [[ "${TXN_ROLLBACK_STATE}" == "incomplete" ]]; then
        return 1
    fi
    TXN_ROLLBACK_STATE="running"
    ROLLBACK_ERRORS=()

    # Reconcile any in-flight move interrupted between mv completion and array bookkeeping (W5R2-S1-01)
    if [[ -n "${TXN_PENDING_ACTIVATE}" ]]; then
        local pending_act="${TXN_PENDING_ACTIVATE}"
        local already_act=0
        local existing_act
        for existing_act in ${TXN_ACTIVATED[@]+"${TXN_ACTIVATED[@]}"}; do
            if [[ "${existing_act}" == "${pending_act}" ]]; then
                already_act=1
                break
            fi
        done
        if [[ "${already_act}" -eq 0 && ( -e "${TXN_PREFIX}/${pending_act}" || -L "${TXN_PREFIX}/${pending_act}" ) ]]; then
            TXN_ACTIVATED+=("${pending_act}")
        fi
        TXN_PENDING_ACTIVATE=""
    fi

    if [[ -n "${TXN_PENDING_BACKUP}" ]]; then
        local pending_bak="${TXN_PENDING_BACKUP}"
        local already_bak=0
        local existing_bak
        for existing_bak in ${TXN_BACKED_UP[@]+"${TXN_BACKED_UP[@]}"}; do
            if [[ "${existing_bak}" == "${pending_bak}" ]]; then
                already_bak=1
                break
            fi
        done
        if [[ "${already_bak}" -eq 0 && ( -e "${BACKUP_IN_PREFIX}/${pending_bak}" || -L "${BACKUP_IN_PREFIX}/${pending_bak}" ) ]]; then
            TXN_BACKED_UP+=("${pending_bak}")
        fi
        TXN_PENDING_BACKUP=""
    fi

    local idx name
    for (( idx = ${#TXN_ACTIVATED[@]} - 1; idx >= 0; idx-- )); do
        name="${TXN_ACTIVATED[$idx]}"
        if [[ -e "${TXN_PREFIX}/${name}" || -L "${TXN_PREFIX}/${name}" ]]; then
            local removed=0
            if [[ -n "${STAGE_IN_PREFIX}" && -d "${STAGE_IN_PREFIX}" && ! -e "${STAGE_IN_PREFIX}/${name}" && ! -L "${STAGE_IN_PREFIX}/${name}" ]]; then
                if mv -T -- "${TXN_PREFIX}/${name}" "${STAGE_IN_PREFIX}/${name}" 2>/dev/null; then
                    removed=1
                fi
            fi
            if [[ "${removed}" -eq 0 ]]; then
                rm -rf -- "${TXN_PREFIX}/${name}" 2>/dev/null || true
            fi
            if [[ -e "${TXN_PREFIX}/${name}" || -L "${TXN_PREFIX}/${name}" ]]; then
                ROLLBACK_ERRORS+=("failed to remove newly activated entry '${TXN_PREFIX}/${name}'")
            fi
        fi
    done

    for (( idx = ${#TXN_BACKED_UP[@]} - 1; idx >= 0; idx-- )); do
        name="${TXN_BACKED_UP[$idx]}"
        if [[ ! -e "${BACKUP_IN_PREFIX}/${name}" && ! -L "${BACKUP_IN_PREFIX}/${name}" ]]; then
            ROLLBACK_ERRORS+=("backed-up entry '${BACKUP_IN_PREFIX}/${name}' is missing during rollback")
            continue
        fi
        if [[ -e "${TXN_PREFIX}/${name}" || -L "${TXN_PREFIX}/${name}" ]]; then
            ROLLBACK_ERRORS+=("cannot restore '${name}': destination '${TXN_PREFIX}/${name}' still exists")
            continue
        fi
        local mv_err=""
        if ! mv_err="$(mv -T -- "${BACKUP_IN_PREFIX}/${name}" "${TXN_PREFIX}/${name}" 2>&1)"; then
            ROLLBACK_ERRORS+=("failed to restore '${name}' from '${BACKUP_IN_PREFIX}/${name}': ${mv_err:-mv failed}")
            continue
        fi
        if [[ ! -e "${TXN_PREFIX}/${name}" && ! -L "${TXN_PREFIX}/${name}" ]]; then
            ROLLBACK_ERRORS+=("verification failed after restoring '${TXN_PREFIX}/${name}': destination missing")
        elif [[ -e "${BACKUP_IN_PREFIX}/${name}" || -L "${BACKUP_IN_PREFIX}/${name}" ]]; then
            ROLLBACK_ERRORS+=("verification failed after restoring '${name}': backup source still present")
        fi
    done

    if [[ "${#ROLLBACK_ERRORS[@]}" -eq 0 ]]; then
        if [[ -n "${BACKUP_IN_PREFIX}" && -d "${BACKUP_IN_PREFIX}" ]]; then
            local rmdir_err=""
            if rmdir_err="$(rmdir -- "${BACKUP_IN_PREFIX}" 2>&1)"; then
                BACKUP_IN_PREFIX=""
            else
                ROLLBACK_ERRORS+=("backup directory '${BACKUP_IN_PREFIX}' could not be verified empty/removed: ${rmdir_err:-rmdir failed}")
            fi
        fi
    fi

    TXN_ACTIVE=0
    if [[ "${#ROLLBACK_ERRORS[@]}" -eq 0 ]]; then
        TXN_ROLLBACK_STATE="verified"
        if [[ -n "${TXN_FILE}" && -f "${TXN_FILE}" ]]; then
            rm -f -- "${TXN_FILE}" 2>/dev/null || true
            TXN_FILE=""
        fi
        if [[ -n "${STAGE_IN_PREFIX}" && -d "${STAGE_IN_PREFIX}" ]]; then
            rm -rf -- "${STAGE_IN_PREFIX}" 2>/dev/null || true
            STAGE_IN_PREFIX=""
        fi
        return 0
    fi
    TXN_ROLLBACK_STATE="incomplete"
    return 1
}

on_signal() {
    local sig="$1"
    local code="$2"
    trap '' INT TERM HUP
    HANDLED_SIGNAL="${sig}"
    if [[ "${TXN_ACTIVE}" -eq 1 && "${TXN_COMMITTED}" -eq 0 && "${TXN_ROLLBACK_STATE}" == "idle" ]]; then
        warn "received SIG${sig} during swap; rolling back before releasing lock..."
        if rollback_swap; then
            warn "rollback verified clean after SIG${sig}"
        else
            warn "ROLLBACK INCOMPLETE after SIG${sig}; manual recovery required (backup preserved at '${BACKUP_IN_PREFIX}', transaction record '${TXN_FILE}')"
            local re
            for re in ${ROLLBACK_ERRORS[@]+"${ROLLBACK_ERRORS[@]}"}; do
                warn "  rollback error: ${re}"
            done
        fi
    fi
    exit "${code}"
}

cleanup() {
    trap '' INT TERM HUP
    if [[ "${TXN_ACTIVE}" -eq 1 && "${TXN_COMMITTED}" -eq 0 && "${TXN_ROLLBACK_STATE}" == "idle" ]]; then
        if ! rollback_swap; then
            warn "ROLLBACK INCOMPLETE on exit; manual recovery required (backup preserved at '${BACKUP_IN_PREFIX}', transaction record '${TXN_FILE}')"
            local re
            for re in ${ROLLBACK_ERRORS[@]+"${ROLLBACK_ERRORS[@]}"}; do
                warn "  rollback error: ${re}"
            done
        fi
    fi

    # Discard recovery metadata ONLY on committed transaction, verified rollback, or pre-swap abort (W5R2-S1-02)
    local safe_to_discard=0
    if [[ "${#ROLLBACK_ERRORS[@]}" -eq 0 ]]; then
        if [[ "${TXN_COMMITTED}" -eq 1 || "${TXN_ROLLBACK_STATE}" == "verified" ]]; then
            safe_to_discard=1
        elif [[ "${TXN_ACTIVE}" -eq 0 && "${TXN_ROLLBACK_STATE}" == "idle" ]]; then
            safe_to_discard=1
        fi
    fi

    if [[ "${safe_to_discard}" -eq 1 ]]; then
        if [[ -n "${STAGE_IN_PREFIX}" && -d "${STAGE_IN_PREFIX}" ]]; then
            rm -rf -- "${STAGE_IN_PREFIX}" 2>/dev/null || true
            STAGE_IN_PREFIX=""
        fi
        local backup_cleared=1
        if [[ -n "${BACKUP_IN_PREFIX}" && -d "${BACKUP_IN_PREFIX}" ]]; then
            if [[ "${TXN_COMMITTED}" -eq 1 ]]; then
                rm -rf -- "${BACKUP_IN_PREFIX}" 2>/dev/null || true
                BACKUP_IN_PREFIX=""
            elif rmdir -- "${BACKUP_IN_PREFIX}" 2>/dev/null; then
                BACKUP_IN_PREFIX=""
            else
                backup_cleared=0
            fi
        fi
        if [[ "${backup_cleared}" -eq 1 && -n "${TXN_FILE}" && -f "${TXN_FILE}" ]]; then
            rm -f -- "${TXN_FILE}" 2>/dev/null || true
            TXN_FILE=""
        fi
    fi

    release_prefix_lock 0

    if [[ -n "${CREATED_PREFIX_PATH}" && -d "${CREATED_PREFIX_PATH}" && "${TXN_COMMITTED}" -eq 0 && "${safe_to_discard}" -eq 1 ]]; then
        rmdir -- "${CREATED_PREFIX_PATH}" 2>/dev/null || true
    fi
    if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
        rm -rf -- "${TMP_DIR}" 2>/dev/null || true
    fi
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --version)
                [[ $# -ge 2 ]] || die "--version requires a value (e.g. v0.2.1)"
                VERSION_EXPLICIT=1
                VERSION="$2"
                if [[ -z "${VERSION}" || "${VERSION}" =~ ^[[:space:]]*$ ]]; then
                    die "--version was explicitly provided as empty/whitespace; omit --version to install the latest release"
                fi
                shift 2
                ;;
            --version=*)
                VERSION_EXPLICIT=1
                VERSION="${1#--version=}"
                if [[ -z "${VERSION}" || "${VERSION}" =~ ^[[:space:]]*$ ]]; then
                    die "--version was explicitly provided as empty/whitespace; omit --version to install the latest release"
                fi
                shift
                ;;
            --prefix)
                [[ $# -ge 2 ]] || die "--prefix requires a directory path"
                PREFIX_EXPLICIT=1
                PREFIX="$2"
                if [[ -z "${PREFIX}" || "${PREFIX}" =~ ^[[:space:]]*$ ]]; then
                    die "--prefix was explicitly provided as empty/whitespace; omit --prefix to use the default ~/.local/specbank"
                fi
                shift 2
                ;;
            --prefix=*)
                PREFIX_EXPLICIT=1
                PREFIX="${1#--prefix=}"
                if [[ -z "${PREFIX}" || "${PREFIX}" =~ ^[[:space:]]*$ ]]; then
                    die "--prefix was explicitly provided as empty/whitespace; omit --prefix to use the default ~/.local/specbank"
                fi
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "unknown argument: $1 (try --help)"
                ;;
        esac
    done
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found on PATH: $1"
}

check_platform() {
    if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4) )); then
        die "Bash >= 4.4 is required (found ${BASH_VERSION:-unknown})"
    fi
    local os arch
    os="$(uname -s)"
    arch="$(uname -m)"
    if [[ "${os}" != "Linux" ]]; then
        die "unsupported OS '${os}': install.sh targets Linux x86_64. On Windows use scripts/install.ps1; on macOS build from source with 'cargo build --release --workspace --locked' or use the Dockerfile."
    fi
    if [[ "${arch}" != "x86_64" && "${arch}" != "amd64" ]]; then
        die "unsupported architecture '${arch}': prebuilt Linux archives currently target ${TARGET_TRIPLE}. Build from source with 'cargo build --release --workspace --locked' or use the multi-arch Dockerfile."
    fi
}

check_gnu_tools() {
    if ! timeout -k 2 5 true >/dev/null 2>&1; then
        die "GNU timeout (supporting -k) is required on PATH"
    fi

    local find_ver=""
    find_ver="$(timeout -k 2 5 find --version 2>/dev/null || true)"
    if [[ "${find_ver}" != *"GNU findutils"* ]] \
        || ! timeout -k 2 5 find /dev/null -mindepth 0 -maxdepth 0 -print0 -printf '' >/dev/null 2>&1; then
        die "GNU find (GNU findutils with -mindepth/-maxdepth/-print0/-printf) is required; BusyBox/BSD find is unsupported"
    fi

    local tar_ver=""
    tar_ver="$(timeout -k 2 5 tar --version 2>/dev/null || true)"
    if [[ "${tar_ver}" != *"GNU tar"* ]] \
        || ! timeout -k 2 5 tar --numeric-owner --no-same-owner --no-same-permissions -tf - < <(head -c 1024 /dev/zero 2>/dev/null) >/dev/null 2>&1; then
        die "GNU tar (with --numeric-owner/--no-same-owner/--no-same-permissions) is required; BusyBox/BSD tar is unsupported"
    fi
}

validate_and_normalize_tag() {
    local raw="$1"
    if [[ -z "${raw}" || "${raw}" =~ ^[[:space:]]*$ ]]; then
        die "release version tag cannot be empty"
    fi
    if [[ "${raw}" =~ [[:cntrl:]] ]]; then
        die "release version tag cannot contain control characters"
    fi
    if [[ "${raw}" != v* ]]; then
        raw="v${raw}"
    fi
    if [[ ! "${raw}" =~ ${STRICT_TAG_REGEX} ]]; then
        die "invalid release tag '${raw}' (expected strict SemVer tag vMAJOR.MINOR.PATCH[-PRERELEASE], e.g. v0.2.1; no leading zeroes or +build)"
    fi
    printf '%s' "${raw}"
}

resolve_latest_tag() {
    local latest_url="${REPO_URL}/releases/latest"
    local effective_url tag_part rc=0
    effective_url="$(curl --proto '=https' --tlsv1.2 --fail --silent --location \
        --max-redirs 5 --connect-timeout 15 --max-time 30 \
        --head -o /dev/null -w '%{url_effective}' \
        "${latest_url}")" || rc=$?

    if [[ "${rc}" -ne 0 ]]; then
        die "failed to resolve latest release from $(sanitize_url "${latest_url}") (curl exit ${rc})"
    fi

    local expected_prefix="${REPO_URL}/releases/tag/"
    if [[ "${effective_url}" != "${expected_prefix}"* ]]; then
        die "unexpected redirect target while resolving latest release: $(sanitize_url "${effective_url}")"
    fi
    tag_part="${effective_url#"${expected_prefix}"}"
    tag_part="${tag_part%%\?*}"
    tag_part="${tag_part%%#*}"
    tag_part="${tag_part%/}"
    validate_and_normalize_tag "${tag_part}" || return 1
}

# Captures physical working directory preserving any trailing newline characters in directory names,
# and fails closed if it contains any control characters (CT1-33).
safe_pwd_p() {
    local raw_x raw
    raw_x="$(pwd -P; printf 'x')" || {
        printf 'specbank-install: error: cannot determine physical working directory\n' >&2
        return 1
    }
    raw="${raw_x%x}"
    if [[ "${raw}" == *$'\n' ]]; then
        raw="${raw%$'\n'}"
    fi
    if [[ -z "${raw}" || "${raw}" != /* ]]; then
        printf 'specbank-install: error: physical working directory is empty or not absolute\n' >&2
        return 1
    fi
    if [[ "${raw}" =~ [[:cntrl:]] ]]; then
        printf 'specbank-install: error: refusing working directory containing control or newline characters; pass an absolute --prefix\n' >&2
        return 1
    fi
    printf '%s' "${raw}"
}

normalize_abs_path() {
    local orig_p="$1"
    local reject_parent="${2:-1}"
    local p="${orig_p}"
    if [[ -z "${p}" ]]; then
        die "path cannot be empty"
    fi
    if [[ "${p}" =~ [[:cntrl:]] ]]; then
        die "refusing path containing control or newline characters"
    fi
    if [[ "${p}" != /* ]]; then
        local base_pwd
        base_pwd="$(safe_pwd_p)" || return 1
        p="${base_pwd}/${p}"
    fi
    if [[ "${p}" =~ [[:cntrl:]] ]]; then
        die "refusing path containing control or newline characters"
    fi

    local -a raw_parts=()
    local -a stack=()
    local IFS='/'
    read -r -a raw_parts <<< "${p}"
    local part
    for part in ${raw_parts[@]+"${raw_parts[@]}"}; do
        case "${part}" in
            ""|".")
                continue
                ;;
            "..")
                if [[ "${reject_parent}" -eq 1 ]]; then
                    die "refusing parent-directory segment ('..') in --prefix '${orig_p}'; pass a direct path without '..'"
                fi
                if [[ "${#stack[@]}" -gt 0 ]]; then
                    unset "stack[$((${#stack[@]} - 1))]"
                fi
                ;;
            *)
                stack+=("${part}")
                ;;
        esac
    done
    if [[ "${#stack[@]}" -eq 0 ]]; then
        printf '/'
    else
        local IFS='/'
        printf '/%s' "${stack[*]}"
    fi
}

check_forbidden_prefix() {
    local candidate="$1"
    local label="$2"
    case "${candidate}" in
        ""|"/"|"/bin"|"/boot"|"/dev"|"/etc"|"/lib"|"/lib64"|"/opt"|"/proc"|"/root"|"/sbin"|"/sys"|"/tmp"|"/usr"|"/usr/local"|"/var"|"/var/tmp")
            die "refusing unsafe --prefix '${label}'; choose a dedicated empty subdirectory (e.g. ~/.local/specbank or ~/.local/share/specbank)"
            ;;
        "/dev/"*|"/proc/"*|"/sys/"*)
            die "refusing virtual filesystem --prefix '${label}'"
            ;;
    esac
    if [[ -n "${HOME:-}" && ! "${HOME}" =~ [[:cntrl:]] ]]; then
        local home_norm home_phys
        home_norm="$(normalize_abs_path "${HOME}" 0)" || return 1
        if [[ "${candidate}" == "${home_norm}" ]]; then
            die "refusing --prefix equal to HOME ('${label}'); use a dedicated empty subdirectory such as '${home_norm}/.local/specbank'"
        fi
        if [[ -d "${HOME}" ]]; then
            home_phys="$(cd -P -- "${HOME}" 2>/dev/null && safe_pwd_p 2>/dev/null || true)"
            if [[ -n "${home_phys}" && "${candidate}" == "${home_phys}" ]]; then
                die "refusing --prefix equal to HOME ('${label}'); use a dedicated empty subdirectory such as '${home_norm}/.local/specbank'"
            fi
        fi
    fi
    if [[ -n "${TMPDIR:-}" && ! "${TMPDIR}" =~ [[:cntrl:]] ]]; then
        local tmp_norm
        tmp_norm="$(normalize_abs_path "${TMPDIR}" 0)" || return 1
        if [[ "${candidate}" == "${tmp_norm}" ]]; then
            die "refusing --prefix equal to TMPDIR ('${label}'); use a dedicated subdirectory"
        fi
    fi
}

assert_prefix_ancestors_safe() {
    local normalized="$1"
    if [[ -z "${normalized}" || "${normalized}" != /* ]]; then
        die "internal error: expected absolute path for ancestor validation"
    fi
    local -a parts=()
    local IFS='/'
    read -r -a parts <<< "${normalized#/}"

    local cur=""
    local deepest_existing="/"
    local tail=""
    local missing_started=0
    local idx=0
    local total="${#parts[@]}"
    local seg

    for seg in ${parts[@]+"${parts[@]}"}; do
        idx=$((idx + 1))
        [[ -n "${seg}" ]] || continue
        cur="${cur}/${seg}"
        if [[ -L "${cur}" ]]; then
            die "refusing symlink in --prefix path: '${cur}'"
        fi
        if [[ -e "${cur}" ]]; then
            if [[ ! -d "${cur}" ]]; then
                if [[ "${idx}" -eq "${total}" ]]; then
                    die "--prefix exists and is not a directory: '${cur}'"
                else
                    die "parent path component is not a directory: '${cur}'"
                fi
            fi
            if [[ "${missing_started}" -eq 0 ]]; then
                deepest_existing="${cur}"
            fi
        else
            missing_started=1
            tail="${tail}/${seg}"
        fi
    done

    local phys_deepest phys_full
    phys_deepest="$(cd -P -- "${deepest_existing}" && safe_pwd_p)" \
        || die "failed to resolve canonical parent path for --prefix '${normalized}'"
    if [[ -z "${phys_deepest}" || "${phys_deepest}" != /* ]]; then
        die "resolved canonical parent path is empty or not absolute for --prefix '${normalized}'"
    fi
    if [[ "${phys_deepest}" == "/" ]]; then
        phys_full="${tail:-/}"
    else
        phys_full="${phys_deepest}${tail}"
    fi
    check_forbidden_prefix "${phys_full}" "${normalized}" || return 1
    printf '%s' "${phys_full}"
}

validate_prefix() {
    local raw="$1"
    if [[ "${PREFIX_EXPLICIT}" -eq 1 ]]; then
        if [[ -z "${raw}" || "${raw}" =~ ^[[:space:]]*$ ]]; then
            die "--prefix was explicitly provided as empty/whitespace; omit --prefix to use the default ~/.local/specbank"
        fi
    fi
    if [[ -n "${raw}" && "${raw}" =~ ^[[:space:]]*$ ]]; then
        die "SPECBANK_PREFIX is whitespace-only; unset it or pass a valid --prefix"
    fi
    if [[ -z "${raw}" ]]; then
        [[ -n "${HOME:-}" ]] || die "HOME is unset; pass --prefix <dir> explicitly"
        if [[ "${HOME}" =~ [[:cntrl:]] ]]; then
            die "HOME contains control or newline characters; pass --prefix <dir> explicitly"
        fi
        raw="${HOME}/.local/specbank"
    fi
    if [[ "${raw}" =~ [[:cntrl:]] ]]; then
        die "refusing --prefix containing control or newline characters"
    fi

    local resolved canonical
    resolved="$(normalize_abs_path "${raw}" 1)" || return 1
    if [[ -z "${resolved}" || "${resolved}" != /* ]]; then
        die "failed to normalize --prefix '${raw}'"
    fi
    check_forbidden_prefix "${resolved}" "${resolved}" || return 1
    canonical="$(assert_prefix_ancestors_safe "${resolved}")" || return 1
    if [[ -z "${canonical}" || "${canonical}" != /* ]]; then
        die "failed to resolve canonical --prefix '${raw}'"
    fi
    printf '%s' "${canonical}"
}

is_safe_managed_name() {
    local name="$1"
    [[ -n "${name}" && "${name}" != "." && "${name}" != ".." \
        && "${name}" != */* && "${name}" != *\\* && "${name}" != *:* \
        && ! "${name}" =~ [[:cntrl:]] \
        && "${name}" != "state" && "${name}" != "${MARKER_FILE_NAME}" \
        && "${name}" != "${LOCK_FILE_NAME}" && "${name}" != "${TXN_FILE_NAME}" ]]
}

# Strictly validates <marker_path> with a bounded RFC-8259 JSON parser (preserving all string whitespace,
# rejecting duplicate/unknown keys, non-integer schemaVersion, mismatched triple, scalar managedEntries,
# duplicate entries, or unsupported names). Prints validated managedEntries (one per line) on stdout.
validate_ownership_marker() {
    local marker_path="$1"
    [[ -f "${marker_path}" && ! -L "${marker_path}" ]] || return 1

    local size_bytes non_nul_bytes
    size_bytes="$(wc -c < "${marker_path}")" || return 1
    size_bytes="${size_bytes//[[:space:]]/}"
    if [[ -z "${size_bytes}" || "${size_bytes}" -le 0 || "${size_bytes}" -gt "${MAX_MARKER_BYTES}" ]]; then
        return 1
    fi
    non_nul_bytes="$(tr -d '\0' < "${marker_path}" | wc -c)" || return 1
    non_nul_bytes="${non_nul_bytes//[[:space:]]/}"
    if [[ "${non_nul_bytes}" != "${size_bytes}" ]]; then
        return 1
    fi

    local parsed_out=""
    parsed_out="$(LC_ALL=C awk -v target_triple="${TARGET_TRIPLE}" '
        function fail() { exit 1 }
        function skip_ws(    c) {
            while (pos <= len) {
                c = substr(src, pos, 1)
                if (c == " " || c == "\t" || c == "\r" || c == "\n") pos++
                else break
            }
        }
        function parse_string(    out, c, esc, hex, code, i, h) {
            if (pos > len || substr(src, pos, 1) != "\"") fail()
            pos++
            out = ""
            while (pos <= len) {
                c = substr(src, pos, 1)
                pos++
                if (c == "\"") return out
                if (c == "\\") {
                    if (pos > len) fail()
                    esc = substr(src, pos, 1)
                    pos++
                    if (esc == "\"") out = out "\""
                    else if (esc == "\\") out = out "\\"
                    else if (esc == "/") out = out "/"
                    else if (esc == "b") out = out "\b"
                    else if (esc == "f") out = out "\f"
                    else if (esc == "n") out = out "\n"
                    else if (esc == "r") out = out "\r"
                    else if (esc == "t") out = out "\t"
                    else if (esc == "u") {
                        if (pos + 3 > len) fail()
                        hex = substr(src, pos, 4)
                        if (hex !~ /^[0-9A-Fa-f]{4}$/) fail()
                        pos += 4
                        code = 0
                        for (i = 1; i <= 4; i++) {
                            h = substr(hex, i, 1)
                            code = code * 16 + index("0123456789abcdef", tolower(h)) - 1
                        }
                        if (code < 32 || code > 126) fail()
                        out = out sprintf("%c", code)
                    } else {
                        fail()
                    }
                } else {
                    if (c ~ /[\001-\037]/) fail()
                    out = out c
                }
            }
            fail()
        }
        function parse_int(    start, c, tok) {
            start = pos
            if (pos <= len && substr(src, pos, 1) == "-") pos++
            while (pos <= len) {
                c = substr(src, pos, 1)
                if (c ~ /[0-9]/) pos++
                else break
            }
            tok = substr(src, start, pos - start)
            if (tok !~ /^-?(0|[1-9][0-9]*)$/) fail()
            if (pos <= len) {
                c = substr(src, pos, 1)
                if (c != " " && c != "\t" && c != "\r" && c != "\n" && c != "," && c != "}" && c != "]") fail()
            }
            return tok
        }
        {
            src = (NR == 1 ? $0 : src "\n" $0)
        }
        END {
            len = length(src)
            pos = 1
            skip_ws()
            if (pos > len || substr(src, pos, 1) != "{") fail()
            pos++
            skip_ws()
            if (pos > len || substr(src, pos, 1) == "}") fail()

            entry_count = 0
            while (1) {
                skip_ws()
                key = parse_string()
                if (key in seen_key) fail()
                seen_key[key] = 1

                skip_ws()
                if (pos > len || substr(src, pos, 1) != ":") fail()
                pos++
                skip_ws()

                if (key == "managedBy" || key == "version" || key == "triple") {
                    val = parse_string()
                    if (val ~ /[\001-\037]/) fail()
                    vals[key] = val
                } else if (key == "schemaVersion") {
                    vals[key] = parse_int()
                } else if (key == "managedEntries") {
                    if (pos > len || substr(src, pos, 1) != "[") fail()
                    pos++
                    skip_ws()
                    if (pos > len || substr(src, pos, 1) == "]") fail()
                    while (1) {
                        skip_ws()
                        ev = parse_string()
                        if (ev ~ /[\001-\037]/) fail()
                        entry_count++
                        if (entry_count > 64) fail()
                        entries[entry_count] = ev
                        skip_ws()
                        if (pos > len) fail()
                        ch = substr(src, pos, 1)
                        if (ch == ",") {
                            pos++
                            continue
                        } else if (ch == "]") {
                            pos++
                            break
                        } else {
                            fail()
                        }
                    }
                } else {
                    fail()
                }

                skip_ws()
                if (pos > len) fail()
                ch = substr(src, pos, 1)
                if (ch == ",") {
                    pos++
                    continue
                } else if (ch == "}") {
                    pos++
                    break
                } else {
                    fail()
                }
            }

            skip_ws()
            if (pos <= len) fail()

            if (!("managedBy" in seen_key) || !("schemaVersion" in seen_key) || !("version" in seen_key) || !("triple" in seen_key) || !("managedEntries" in seen_key)) fail()
            if (vals["managedBy"] != "specbank") fail()
            if (vals["schemaVersion"] != "1") fail()
            if (vals["triple"] != target_triple) fail()
            if (entry_count < 1) fail()

            printf "VER\t%s\n", vals["version"]
            for (i = 1; i <= entry_count; i++) {
                printf "ENTRY\t%s\n", entries[i]
            }
        }
    ' "${marker_path}")" || return 1

    local -A supported_v1=()
    local s
    for s in "${SUPPORTED_V1_MANAGED_ITEMS[@]}"; do
        supported_v1["${s}"]=1
    done

    local -A seen_entries=()
    local -a parsed_entries=()
    local marker_ver=""
    local line kind val
    while IFS= read -r line; do
        kind="${line%%$'\t'*}"
        val="${line#*$'\t'}"
        if [[ "${kind}" == "VER" ]]; then
            [[ -z "${marker_ver}" ]] || return 1
            marker_ver="${val}"
        elif [[ "${kind}" == "ENTRY" ]]; then
            if ! is_safe_managed_name "${val}"; then
                return 1
            fi
            if [[ -z "${supported_v1["${val}"]+x}" ]]; then
                return 1
            fi
            if [[ -n "${seen_entries["${val}"]+x}" ]]; then
                return 1
            fi
            seen_entries["${val}"]=1
            parsed_entries+=("${val}")
        else
            return 1
        fi
    done <<< "${parsed_out}"

    if [[ -z "${marker_ver}" || ! "${marker_ver}" =~ ${STRICT_TAG_REGEX} ]]; then
        return 1
    fi
    if [[ "${#parsed_entries[@]}" -eq 0 ]]; then
        return 1
    fi

    local e
    for e in "${parsed_entries[@]}"; do
        printf '%s\n' "${e}"
    done
    return 0
}

# Probes an existing regular lock file with non-blocking flock without masking OS errors (CT1-24, CT1-30).
probe_existing_lock() {
    local lock_path="$1"
    local out="" rc=0
    out="$({
        exec 9>>"${lock_path}"
        printf '__SPECBANK_LOCK_OPENED__\n'
        flock -n 9 || exit 22
        exit 0
    } 2>&1)" || rc=$?

    if [[ "${rc}" -eq 0 ]]; then
        return 0
    fi
    if [[ "${rc}" -eq 22 ]]; then
        local err_msg="${out#__SPECBANK_LOCK_OPENED__}"
        err_msg="${err_msg#$'\n'}"
        if [[ -n "${err_msg}" ]]; then
            die "failed to probe advisory lock on '${lock_path}': ${err_msg}"
        fi
        die "another specbank installation/upgrade is currently holding advisory lock '${lock_path}'"
    fi
    local clean_err="${out#__SPECBANK_LOCK_OPENED__}"
    clean_err="${clean_err#$'\n'}"
    die "failed to open existing lock file '${lock_path}': ${clean_err:-exit ${rc}}"
}

# Pre-flight & commit-time ownership check (I01, CT1-08, CT1-30).
# Prints previous owned managed entries (if upgrade) one per line.
assert_prefix_ownership() {
    local prefix="$1"
    local ignore_lock="${2:-0}"

    if [[ -z "${prefix}" || "${prefix}" != /* ]]; then
        die "internal error: invalid empty or non-absolute prefix in ownership check"
    fi
    if [[ ! -e "${prefix}" && ! -L "${prefix}" ]]; then
        return 0
    fi
    if [[ -L "${prefix}" ]]; then
        die "refusing symlinked install prefix: '${prefix}'"
    fi
    if [[ ! -d "${prefix}" ]]; then
        die "--prefix exists and is not a directory: '${prefix}'"
    fi

    # Checked error-reporting directory enumeration (never mistakes EACCES/unreadable dir for empty) (CT1-08)
    local find_fd find_pid find_rc=0
    local -a all_children=()
    local child
    exec {find_fd}< <(LC_ALL=C find "${prefix}" -mindepth 1 -maxdepth 1 -print0 2>/dev/null)
    find_pid=$!
    while IFS= read -r -d '' child <&"${find_fd}"; do
        all_children+=("${child##*/}")
    done
    exec {find_fd}<&-
    wait "${find_pid}" || find_rc=$?
    if [[ "${find_rc}" -ne 0 ]]; then
        die "failed to enumerate directory '${prefix}' (exit ${find_rc}; check directory permissions)"
    fi

    local -a children=()
    local saw_lock=0
    local saw_txn=0
    local base
    for base in ${all_children[@]+"${all_children[@]}"}; do
        if [[ "${base}" == "${TXN_FILE_NAME}" ]]; then
            saw_txn=1
            continue
        fi
        if [[ "${base}" == "${LOCK_FILE_NAME}" ]]; then
            saw_lock=1
            continue
        fi
        children+=("${base}")
    done

    if [[ "${saw_txn}" -eq 1 ]]; then
        local txn_path="${prefix}/${TXN_FILE_NAME}"
        local txn_summary=""
        if [[ -f "${txn_path}" && ! -L "${txn_path}" ]]; then
            txn_summary="$(head -c 512 "${txn_path}" 2>/dev/null | tr '\r\n' '; ' || true)"
        fi
        die "incomplete prior SpecBank swap detected (${txn_path}${txn_summary:+: ${txn_summary}}); inspect and recover manually from the recorded backup directory before retrying"
    fi

    if [[ "${saw_lock}" -eq 1 ]]; then
        local lock_path="${prefix}/${LOCK_FILE_NAME}"
        if [[ -L "${lock_path}" ]]; then
            die "refusing symlinked lock path inside install prefix: ${lock_path}"
        fi
        if [[ -d "${lock_path}" ]]; then
            die "found legacy lock directory '${lock_path}'; if no older SpecBank installer is running, remove it manually and retry"
        fi
        if [[ ! -f "${lock_path}" ]]; then
            die "refusing non-regular lock path inside install prefix: ${lock_path}"
        fi
        if [[ "${ignore_lock}" -ne 1 ]]; then
            probe_existing_lock "${lock_path}" || return 1
        fi
    fi

    if [[ "${#children[@]}" -eq 0 ]]; then
        return 0
    fi

    local marker_path="${prefix}/${MARKER_FILE_NAME}"
    local prev_entries=""
    if ! prev_entries="$(validate_ownership_marker "${marker_path}")"; then
        die "refusing to install into non-empty directory '${prefix}' without a valid ${MARKER_FILE_NAME} ownership marker; choose a dedicated empty directory (e.g. ~/.local/specbank or ~/.local/share/specbank)"
    fi

    if [[ -n "${prev_entries}" ]]; then
        printf '%s\n' "${prev_entries}"
    fi
}

download_https() {
    local url="$1"
    local dest="$2"
    local max_bytes="$3"
    local safe_url
    safe_url="$(sanitize_url "${url}")"

    if [[ "${url}" != "${REPO_URL}/releases/download/"* ]]; then
        die "refusing download from unexpected URL: ${safe_url}"
    fi

    local cap_plus_one=$((max_bytes + 1))
    local rc=0
    curl --proto '=https' --tlsv1.2 --fail --silent --location \
        --max-redirs 5 --connect-timeout 15 --max-time 300 \
        --max-filesize "${max_bytes}" \
        "${url}" | head -c "${cap_plus_one}" > "${dest}" || rc=$?

    local actual_bytes=0
    if [[ -f "${dest}" ]]; then
        actual_bytes="$(wc -c < "${dest}")"
        actual_bytes="${actual_bytes//[[:space:]]/}"
    fi

    if [[ "${actual_bytes}" -gt "${max_bytes}" ]]; then
        rm -f -- "${dest}"
        die "download stream exceeded maximum size limit (${max_bytes} bytes) from ${safe_url}"
    fi
    if [[ "${rc}" -ne 0 ]]; then
        rm -f -- "${dest}"
        if [[ "${rc}" -eq 63 ]]; then
            die "remote file exceeded maximum size limit (${max_bytes} bytes) at ${safe_url}"
        fi
        die "failed to download ${safe_url} (exit ${rc})"
    fi
    if [[ "${actual_bytes}" -le 0 ]]; then
        rm -f -- "${dest}"
        die "downloaded file is empty from ${safe_url}"
    fi
}

verify_sha256() {
    local sums_file="$1"
    local archive_name="$2"
    local work_dir="$3"
    local archive_file="${work_dir}/${archive_name}"

    local sums_size archive_size
    sums_size="$(wc -c < "${sums_file}")"
    sums_size="${sums_size//[[:space:]]/}"
    if [[ -z "${sums_size}" || "${sums_size}" -le 0 || "${sums_size}" -gt "${MAX_CHECKSUMS_BYTES}" ]]; then
        die "SHA256SUMS.txt size (${sums_size:-0} bytes) outside allowed bounds (1..${MAX_CHECKSUMS_BYTES})"
    fi
    archive_size="$(wc -c < "${archive_file}")"
    archive_size="${archive_size//[[:space:]]/}"
    if [[ -z "${archive_size}" || "${archive_size}" -le 0 || "${archive_size}" -gt "${MAX_ARCHIVE_BYTES}" ]]; then
        die "archive size (${archive_size:-0} bytes) outside allowed bounds (1..${MAX_ARCHIVE_BYTES})"
    fi

    local match_count=0
    local expected_hash=""
    local line hash_val file_val

    while IFS= read -r line || [[ -n "${line}" ]]; do
        line="${line%$'\r'}"
        if [[ "${line}" =~ ^([0-9a-fA-F]{64})[[:space:]]+\*?(\./)?([^[:space:]]+)$ ]]; then
            hash_val="${BASH_REMATCH[1]}"
            file_val="${BASH_REMATCH[3]}"
            if [[ "${file_val}" == "${archive_name}" ]]; then
                expected_hash="$(printf '%s' "${hash_val}" | tr '[:upper:]' '[:lower:]')"
                match_count=$((match_count + 1))
            fi
        fi
    done < "${sums_file}"

    if [[ "${match_count}" -eq 0 ]]; then
        die "SHA256SUMS.txt does not contain an entry for '${archive_name}'"
    fi
    if [[ "${match_count}" -gt 1 ]]; then
        die "SHA256SUMS.txt contains multiple entries (${match_count}) for '${archive_name}'"
    fi

    printf '%s  %s\n' "${expected_hash}" "${archive_name}" > "${work_dir}/expected.sha256"
    if command -v sha256sum >/dev/null 2>&1; then
        (cd "${work_dir}" && sha256sum --check --strict --status expected.sha256) \
            || die "SHA-256 verification FAILED for ${archive_name} (expected ${expected_hash}); aborting without extraction"
    elif command -v shasum >/dev/null 2>&1; then
        (cd "${work_dir}" && shasum -a 256 -c expected.sha256 >/dev/null) \
            || die "SHA-256 verification FAILED for ${archive_name} (expected ${expected_hash}); aborting without extraction"
    else
        die "neither sha256sum nor shasum found on PATH; cannot verify archive checksum"
    fi
    info "SHA-256 verified (${expected_hash})"
}

inspect_and_extract_tar() {
    local archive_path="$1"
    local expected_root="$2"
    local stage_dir="$3"
    local list_file="${TMP_DIR}/tar-list.txt"
    local verbose_file="${TMP_DIR}/tar-verbose.txt"
    local limit_lines=$((MAX_ARCHIVE_ENTRIES + 1))
    local limit_bytes=$((MAX_METADATA_LIST_BYTES + 1))

    # Bounded gzip-bomb pre-check BEFORE invoking tar
    local gzip_cap_plus_one=$((MAX_GZIP_STREAM_BYTES + 1))
    local gzip_bytes="" gzip_rc=0
    gzip_bytes="$(timeout -k 5 "${ARCHIVE_OP_TIMEOUT_SECS}" gzip -dc -- "${archive_path}" \
        | timeout -k 5 "${ARCHIVE_OP_TIMEOUT_SECS}" head -c "${gzip_cap_plus_one}" \
        | wc -c)" || gzip_rc=$?
    gzip_bytes="${gzip_bytes//[[:space:]]/}"
    if [[ -z "${gzip_bytes}" || ! "${gzip_bytes}" =~ ^(0|[1-9][0-9]{0,11})$ ]]; then
        if [[ "${gzip_rc}" -eq 124 || "${gzip_rc}" -eq 137 ]]; then
            die "gzip archive decompression pre-check timed out after ${ARCHIVE_OP_TIMEOUT_SECS}s"
        fi
        die "failed to measure decompressed gzip archive stream size"
    fi
    if (( 10#${gzip_bytes} > MAX_GZIP_STREAM_BYTES )); then
        die "decompressed gzip archive stream exceeds safety ceiling (${MAX_GZIP_STREAM_BYTES} bytes)"
    fi
    if [[ "${gzip_rc}" -eq 124 || "${gzip_rc}" -eq 137 ]]; then
        die "gzip archive decompression pre-check timed out after ${ARCHIVE_OP_TIMEOUT_SECS}s"
    fi
    if [[ "${gzip_rc}" -ne 0 ]]; then
        die "corrupt or unreadable gzip archive stream (exit ${gzip_rc})"
    fi
    if (( 10#${gzip_bytes} == 0 )); then
        die "decompressed gzip archive stream is empty"
    fi

    # Bounded metadata capture — never persists unbounded tar listings
    local list_rc=0 verbose_rc=0
    LC_ALL=C timeout -k 5 "${ARCHIVE_OP_TIMEOUT_SECS}" tar -tzf "${archive_path}" \
        | timeout -k 5 "${ARCHIVE_OP_TIMEOUT_SECS}" head -n "${limit_lines}" \
        | head -c "${limit_bytes}" > "${list_file}" || list_rc=$?
    LC_ALL=C timeout -k 5 "${ARCHIVE_OP_TIMEOUT_SECS}" tar --numeric-owner -tvzf "${archive_path}" \
        | timeout -k 5 "${ARCHIVE_OP_TIMEOUT_SECS}" head -n "${limit_lines}" \
        | head -c "${limit_bytes}" > "${verbose_file}" || verbose_rc=$?

    local list_bytes verbose_bytes
    list_bytes="$(wc -c < "${list_file}")"
    list_bytes="${list_bytes//[[:space:]]/}"
    verbose_bytes="$(wc -c < "${verbose_file}")"
    verbose_bytes="${verbose_bytes//[[:space:]]/}"
    if [[ "${list_bytes}" -gt "${MAX_METADATA_LIST_BYTES}" || "${verbose_bytes}" -gt "${MAX_METADATA_LIST_BYTES}" ]]; then
        die "archive metadata listing exceeds safety ceiling (${MAX_METADATA_LIST_BYTES} bytes)"
    fi

    local -a plain_lines=()
    local -a verbose_lines=()
    local ln
    while IFS= read -r ln || [[ -n "${ln}" ]]; do
        plain_lines+=("${ln}")
    done < "${list_file}"
    while IFS= read -r ln || [[ -n "${ln}" ]]; do
        verbose_lines+=("${ln}")
    done < "${verbose_file}"

    local count="${#plain_lines[@]}"
    if [[ "${count}" -gt "${MAX_ARCHIVE_ENTRIES}" || "${#verbose_lines[@]}" -gt "${MAX_ARCHIVE_ENTRIES}" ]]; then
        die "archive exceeds maximum entry limit (${MAX_ARCHIVE_ENTRIES})"
    fi
    if [[ "${list_rc}" -eq 124 || "${list_rc}" -eq 137 ]]; then
        die "listing tar archive contents timed out after ${ARCHIVE_OP_TIMEOUT_SECS}s"
    fi
    if [[ "${list_rc}" -ne 0 ]]; then
        die "failed to list tar archive contents (exit ${list_rc})"
    fi
    if [[ "${verbose_rc}" -eq 124 || "${verbose_rc}" -eq 137 ]]; then
        die "inspecting tar archive metadata timed out after ${ARCHIVE_OP_TIMEOUT_SECS}s"
    fi
    if [[ "${verbose_rc}" -ne 0 ]]; then
        die "failed to inspect tar archive metadata (GNU tar with --numeric-owner required; exit ${verbose_rc})"
    fi
    if [[ "${count}" -eq 0 ]]; then
        die "archive is empty"
    fi
    if [[ "${count}" -ne "${#verbose_lines[@]}" ]]; then
        die "archive listing mismatch (possible embedded newline in entry name)"
    fi

    local -A seen_paths=()
    local -A regular_files=()
    local total_declared_bytes=0
    local i vline entry entry_type entry_size parsed_path norm rel_under_root

    # Pre-extraction single-pass validation: types, sizes, cumulative bytes, path safety, duplicates, required inventory
    local vline_re='^([-dlcbps][^[:space:]]+)[[:space:]]+[^[:space:]]+[[:space:]]+([0-9]+)[[:space:]]+[0-9]{4}-[0-9]{2}-[0-9]{2}[[:space:]]+[0-9]{2}:[0-9]{2}(:[0-9]{2})?[[:space:]]+(.+)$'
    for (( i = 0; i < count; i++ )); do
        vline="${verbose_lines[$i]}"
        entry="${plain_lines[$i]}"

        [[ -n "${entry}" ]] || die "archive contains an empty path entry"
        if [[ "${entry}" =~ [[:cntrl:]] ]]; then
            die "archive contains control characters in entry path"
        fi
        if [[ ! "${vline}" =~ ${vline_re} ]]; then
            die "refusing unparseable or non-standard tar metadata record: ${vline}"
        fi
        entry_type="${BASH_REMATCH[1]:0:1}"
        entry_size="${BASH_REMATCH[2]}"
        parsed_path="${BASH_REMATCH[4]}"

        if [[ "${entry_type}" != "-" && "${entry_type}" != "d" ]]; then
            die "refusing archive entry with disallowed file type '${entry_type}': ${entry}"
        fi
        if [[ "${parsed_path}" != "${entry}" ]]; then
            die "archive path mismatch between verbose and plain listing (possible link or whitespace trick): ${entry}"
        fi

        # Validate decimal range BEFORE Bash 64-bit arithmetic to prevent integer-wrap or octal bypass
        if [[ ! "${entry_size}" =~ ^(0|[1-9][0-9]{0,8})$ ]]; then
            die "refusing invalid or out-of-range archive entry size '${entry_size}': ${entry}"
        fi
        if [[ "${entry_type}" == "d" ]] && (( 10#${entry_size} != 0 )); then
            die "refusing directory entry with non-zero byte size (${entry_size}): ${entry}"
        fi
        if (( 10#${entry_size} > MAX_MEMBER_BYTES )); then
            die "archive entry '${entry}' exceeds per-member ceiling (${MAX_MEMBER_BYTES} bytes)"
        fi
        total_declared_bytes=$((total_declared_bytes + 10#${entry_size}))
        if (( total_declared_bytes > MAX_UNCOMPRESSED_BYTES )); then
            die "archive uncompressed size exceeds safety ceiling (${MAX_UNCOMPRESSED_BYTES} bytes)"
        fi

        if [[ "${entry}" == /* ]]; then
            die "refusing absolute path in archive: ${entry}"
        fi
        if [[ "${entry}" == *\\* ]]; then
            die "refusing backslash path in archive: ${entry}"
        fi
        norm="${entry%/}"
        if [[ -z "${norm}" || "${norm}" == "." || "${norm}" == ".." \
            || "${norm}" == "../"* || "${norm}" == *"/.." || "${norm}" == *"/../"* \
            || "${norm}" == "./"* || "${norm}" == *"/." || "${norm}" == *"/./"* \
            || "${norm}" == *"//"* ]]; then
            die "refusing path traversal or degenerate entry in archive: ${entry}"
        fi
        if [[ "${norm}" != "${expected_root}" && "${norm}" != "${expected_root}/"* ]]; then
            die "refusing archive entry outside expected root '${expected_root}': ${entry}"
        fi

        # Reject duplicate entries (I03)
        if [[ -n "${seen_paths["${norm}"]+x}" ]]; then
            die "refusing duplicate archive entry: ${entry}"
        fi
        seen_paths["${norm}"]=1

        if [[ "${entry_type}" == "-" && "${norm}" == "${expected_root}/"* ]]; then
            rel_under_root="${norm#"${expected_root}/"}"
            regular_files["${rel_under_root}"]=1
        fi
    done

    # Verify ALL required release payload members are present as regular files BEFORE extraction (I03)
    local req
    local -a missing_files=()
    for req in "${REQUIRED_PAYLOAD_FILES[@]}"; do
        if [[ -z "${regular_files["${req}"]+x}" ]]; then
            missing_files+=("${req}")
        fi
    done
    if [[ "${#missing_files[@]}" -gt 0 ]]; then
        die "archive is missing required SpecBank payload file(s): ${missing_files[*]}"
    fi

    mkdir -p "${stage_dir}"
    local extract_rc=0
    timeout -k 5 "${ARCHIVE_OP_TIMEOUT_SECS}" \
        tar --no-same-owner --no-same-permissions -xzf "${archive_path}" -C "${stage_dir}" \
        || extract_rc=$?
    if [[ "${extract_rc}" -eq 124 || "${extract_rc}" -eq 137 ]]; then
        die "extracting verified archive timed out after ${ARCHIVE_OP_TIMEOUT_SECS}s"
    fi
    if [[ "${extract_rc}" -ne 0 ]]; then
        die "failed to extract verified archive (exit ${extract_rc})"
    fi

    local extracted_root="${stage_dir}/${expected_root}"
    [[ -d "${extracted_root}" && ! -L "${extracted_root}" ]] || die "extracted archive root missing: ${expected_root}"

    # Post-extraction disk verification: no symlinks/special files, exact byte ceiling, all regular files present (I03, I06)
    local bad_nodes
    bad_nodes="$(find "${extracted_root}" ! -type f ! -type d)"
    if [[ -n "${bad_nodes}" ]]; then
        die "refusing unexpected non-regular file or symlink in extracted archive: ${bad_nodes}"
    fi

    local actual_extracted_bytes
    actual_extracted_bytes="$(find "${extracted_root}" -type f -printf '%s\n' \
        | awk '{ sum += $1 } END { print (sum + 0) }')"
    if [[ -z "${actual_extracted_bytes}" || ! "${actual_extracted_bytes}" =~ ^(0|[1-9][0-9]{0,11})$ ]] \
        || (( 10#${actual_extracted_bytes} > MAX_UNCOMPRESSED_BYTES )); then
        die "extracted archive exceeded safety ceiling (${MAX_UNCOMPRESSED_BYTES} bytes)"
    fi

    for req in "${REQUIRED_PAYLOAD_FILES[@]}"; do
        if [[ ! -f "${extracted_root}/${req}" || -L "${extracted_root}/${req}" || ! -s "${extracted_root}/${req}" ]]; then
            die "post-extraction check failed: invalid or missing required regular file '${req}'"
        fi
    done
    local managed
    for managed in "${MANAGED_ITEMS[@]}"; do
        if [[ ! -e "${extracted_root}/${managed}" ]]; then
            die "post-extraction check failed: managed payload entry missing '${managed}'"
        fi
    done

    chmod 0755 "${extracted_root}/bin/specbank"
    chmod 0755 "${extracted_root}/lib/libspecbank_ffi.so"
}

# Bounded version probe: enforces wall-clock deadline and output byte cap, terminating & reaping on failure (CT1-21).
verify_version_output() {
    local bin_path="$1"
    local expected_tag="$2"
    [[ -f "${bin_path}" && ! -L "${bin_path}" && -x "${bin_path}" ]] \
        || die "binary missing or not executable for version check: ${bin_path}"

    local expected_ver="${expected_tag#v}"
    local probe_dir="${TMP_DIR:-${TMPDIR:-/tmp}}"
    local probe_out
    probe_out="$(mktemp "${probe_dir}/specbank-ver.XXXXXX")" || die "failed to create temp file for version probe"

    local probe_fd child_pid child_rc=0 reader_rc=0
    local cap_plus_one=$((MAX_VERSION_OUTPUT_BYTES + 1))

    exec {probe_fd}< <(exec timeout -k 2 "${VERSION_PROBE_TIMEOUT_SECS}" "${bin_path}" --version </dev/null 2>/dev/null)
    child_pid=$!
    timeout -k 2 "${VERSION_PROBE_TIMEOUT_SECS}" head -c "${cap_plus_one}" <&"${probe_fd}" > "${probe_out}" || reader_rc=$?
    exec {probe_fd}<&-

    if [[ "${reader_rc}" -eq 124 || "${reader_rc}" -eq 137 ]]; then
        kill -TERM "${child_pid}" 2>/dev/null || true
        wait "${child_pid}" 2>/dev/null || true
        rm -f -- "${probe_out}"
        die "binary --version output reader timed out after ${VERSION_PROBE_TIMEOUT_SECS}s: ${bin_path}"
    fi
    if [[ "${reader_rc}" -ne 0 ]]; then
        kill -TERM "${child_pid}" 2>/dev/null || true
        wait "${child_pid}" 2>/dev/null || true
        rm -f -- "${probe_out}"
        die "binary --version output reader failed (exit ${reader_rc}): ${bin_path}"
    fi

    local out_bytes non_nul_bytes
    out_bytes="$(wc -c < "${probe_out}")"
    out_bytes="${out_bytes//[[:space:]]/}"
    if [[ -n "${out_bytes}" ]] && (( out_bytes > MAX_VERSION_OUTPUT_BYTES )); then
        kill -TERM "${child_pid}" 2>/dev/null || true
        wait "${child_pid}" 2>/dev/null || true
        rm -f -- "${probe_out}"
        die "binary --version output exceeded safety ceiling (${MAX_VERSION_OUTPUT_BYTES} bytes): ${bin_path}"
    fi

    wait "${child_pid}" || child_rc=$?
    if [[ "${child_rc}" -eq 124 || "${child_rc}" -eq 137 ]]; then
        rm -f -- "${probe_out}"
        die "binary --version probe timed out after ${VERSION_PROBE_TIMEOUT_SECS}s: ${bin_path}"
    fi
    if [[ "${child_rc}" -ne 0 ]]; then
        rm -f -- "${probe_out}"
        die "binary failed --version check (exit ${child_rc}): ${bin_path}"
    fi

    non_nul_bytes="$(tr -d '\0' < "${probe_out}" | wc -c)"
    non_nul_bytes="${non_nul_bytes//[[:space:]]/}"
    if [[ "${non_nul_bytes}" != "${out_bytes}" ]]; then
        rm -f -- "${probe_out}"
        die "binary produced NUL bytes in --version output: ${bin_path}"
    fi

    local first_line="" line
    while IFS= read -r line || [[ -n "${line}" ]]; do
        line="${line%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        if [[ -n "${line}" ]]; then
            first_line="${line}"
            break
        fi
    done < "${probe_out}"
    rm -f -- "${probe_out}"

    [[ -n "${first_line}" ]] || die "binary produced empty --version output: ${bin_path}"

    local norm="${first_line}"
    if [[ "${norm}" =~ ^specbank[[:space:]]+(.+)$ ]]; then
        norm="${BASH_REMATCH[1]}"
    fi
    norm="${norm#v}"

    if [[ "${norm}" != "${expected_ver}" ]]; then
        die "version mismatch for '${bin_path}': expected '${expected_ver}' (tag ${expected_tag}), got '${first_line}'"
    fi
    printf '%s' "${first_line}"
}

write_ownership_marker() {
    local dest="$1"
    local tag="$2"
    local i last=$(( ${#MANAGED_ITEMS[@]} - 1 ))
    {
        printf '{\n'
        printf '  "managedBy": "specbank",\n'
        printf '  "schemaVersion": 1,\n'
        printf '  "version": "%s",\n' "${tag}"
        printf '  "triple": "%s",\n' "${TARGET_TRIPLE}"
        printf '  "managedEntries": [\n'
        for (( i = 0; i < ${#MANAGED_ITEMS[@]}; i++ )); do
            if [[ "${i}" -lt "${last}" ]]; then
                printf '    "%s",\n' "${MANAGED_ITEMS[$i]}"
            else
                printf '    "%s"\n' "${MANAGED_ITEMS[$i]}"
            fi
        done
        printf '  ]\n'
        printf '}\n'
    } > "${dest}"
}

acquire_prefix_lock() {
    local prefix="$1"
    local lock_path="${prefix}/${LOCK_FILE_NAME}"
    if [[ -L "${lock_path}" ]]; then
        die "refusing symlinked lock path inside install prefix: ${lock_path}"
    fi
    if [[ -d "${lock_path}" ]]; then
        die "found legacy lock directory '${lock_path}'; if no older SpecBank installer is running, remove it manually and retry"
    fi
    if [[ -e "${lock_path}" && ! -f "${lock_path}" ]]; then
        die "refusing non-regular lock path inside install prefix: ${lock_path}"
    fi

    local err_dir="${TMP_DIR:-${TMPDIR:-/tmp}}"
    local open_err_file
    open_err_file="$(mktemp "${err_dir}/specbank-lock.XXXXXX")" || die "failed to allocate lock diagnostic file"

    local open_rc=0
    set +e
    { exec {LOCK_FD}>>"${lock_path}"; } 2>"${open_err_file}"
    open_rc=$?
    set -e
    if [[ "${open_rc}" -ne 0 ]]; then
        local open_err=""
        if [[ -f "${open_err_file}" ]]; then
            open_err="$(tr '\r\n' ' ' < "${open_err_file}")"
        fi
        rm -f -- "${open_err_file}"
        die "failed to open lock file '${lock_path}': ${open_err:-exit ${open_rc}}"
    fi
    rm -f -- "${open_err_file}"

    local flock_err="" flock_rc=0
    flock_err="$(flock -n "${LOCK_FD}" 2>&1)" || flock_rc=$?
    if [[ "${flock_rc}" -ne 0 ]]; then
        { exec {LOCK_FD}>&-; } 2>/dev/null || true
        LOCK_FD=""
        if [[ -n "${flock_err}" ]]; then
            die "failed to acquire advisory lock on '${lock_path}': ${flock_err}"
        fi
        die "another specbank installation/upgrade is currently holding advisory lock '${lock_path}'"
    fi

    # Verify lock path still references the exact inode we locked (guards against unlink-recreate race)
    if [[ -e "/proc/self/fd/${LOCK_FD}" ]] && ! [[ "${lock_path}" -ef "/proc/self/fd/${LOCK_FD}" ]]; then
        { exec {LOCK_FD}>&-; } 2>/dev/null || true
        LOCK_FD=""
        die "lock file '${lock_path}' changed concurrently during acquisition; retry"
    fi
    LOCK_FILE="${lock_path}"
}

install_managed_payload() {
    local extracted_root="$1"
    local prefix="$2"
    local expected_tag="$3"

    # Re-verify ancestors & ownership BEFORE creating prefix or acquiring lock (I01, I04)
    local canonical
    canonical="$(assert_prefix_ancestors_safe "${prefix}")" || exit 1
    if [[ "${canonical}" != "${prefix}" ]]; then
        die "install prefix changed canonical identity before commit ('${prefix}' -> '${canonical}')"
    fi
    assert_prefix_ownership "${prefix}" 0 >/dev/null || exit 1

    if [[ ! -d "${prefix}" ]]; then
        mkdir -p -- "${prefix}"
        CREATED_PREFIX_PATH="${prefix}"
    fi
    canonical="$(assert_prefix_ancestors_safe "${prefix}")" || exit 1
    if [[ "${canonical}" != "${prefix}" ]]; then
        die "install prefix changed canonical identity after creation ('${prefix}' -> '${canonical}')"
    fi

    # Acquire process-scoped advisory lock file (CT1-24, CT1-30)
    acquire_prefix_lock "${prefix}"

    # Re-verify ownership AFTER holding the lock (closes TOCTOU race) (I01)
    local prev_entries_raw=""
    prev_entries_raw="$(assert_prefix_ownership "${prefix}" 1)" || exit 1

    local is_upgrade=0
    local -A prev_owned=()
    local -a entries_to_backup=()
    local item
    if [[ -n "${prev_entries_raw}" ]]; then
        is_upgrade=1
        while IFS= read -r item; do
            [[ -n "${item}" ]] || continue
            if [[ -z "${prev_owned["${item}"]+x}" ]]; then
                prev_owned["${item}"]=1
                entries_to_backup+=("${item}")
            fi
        done <<< "${prev_entries_raw}"
        entries_to_backup+=("${MARKER_FILE_NAME}")
    fi

    # Fail-closed collision guard (CT1-01): refuse any existing destination not explicitly owned by previous marker
    for item in "${MANAGED_ITEMS[@]}"; do
        if [[ -e "${prefix}/${item}" || -L "${prefix}/${item}" ]]; then
            if [[ "${is_upgrade}" -eq 0 || -z "${prev_owned["${item}"]+x}" ]]; then
                die "refusing upgrade collision: '${prefix}/${item}' exists but is not listed as owned in ${MARKER_FILE_NAME}; move or remove it manually before upgrading"
            fi
        fi
    done

    for item in ${entries_to_backup[@]+"${entries_to_backup[@]}"} "${MANAGED_ITEMS[@]}"; do
        if [[ -L "${prefix}/${item}" ]]; then
            die "refusing to overwrite symlink inside install prefix: ${prefix}/${item}"
        fi
    done

    # Private, randomly named staging & backup directories on the destination mount (never PID-based) (I02, I04)
    STAGE_IN_PREFIX="$(mktemp -d "${prefix}/.specbank-stage.XXXXXX")"
    chmod 0700 "${STAGE_IN_PREFIX}"
    BACKUP_IN_PREFIX="$(mktemp -d "${prefix}/.specbank-prev.XXXXXX")"
    chmod 0700 "${BACKUP_IN_PREFIX}"

    for item in "${MANAGED_ITEMS[@]}"; do
        [[ -e "${extracted_root}/${item}" ]] || die "staged payload missing required managed entry: ${item}"
        cp -R -- "${extracted_root}/${item}" "${STAGE_IN_PREFIX}/${item}"
    done
    write_ownership_marker "${STAGE_IN_PREFIX}/${MARKER_FILE_NAME}" "${expected_tag}"

    # Record recoverable transaction state before mutating prefix (CT1-13, W5R2-S1-03)
    TXN_FILE="${prefix}/${TXN_FILE_NAME}"
    {
        printf 'phase=swapping\n'
        printf 'version=%s\n' "${expected_tag}"
        printf 'backup_dir=%s\n' "${BACKUP_IN_PREFIX}"
        printf 'stage_dir=%s\n' "${STAGE_IN_PREFIX}"
    } > "${TXN_FILE}"
    sync -- "${TXN_FILE}" "${prefix}" 2>/dev/null || sync 2>/dev/null || true

    TXN_PREFIX="${prefix}"
    TXN_BACKED_UP=()
    TXN_ACTIVATED=()
    TXN_PENDING_BACKUP=""
    TXN_PENDING_ACTIVATE=""
    TXN_COMMITTED=0
    TXN_ROLLBACK_STATE="idle"
    ROLLBACK_ERRORS=()
    CLEANUP_WARNINGS=()
    TXN_ACTIVE=1

    local swap_failed=0
    local fail_reason=""
    local activated_ver=""

    # Step A: Move ONLY previous owned entries + old marker to backup dir (state/ and unowned files untouched)
    for item in ${entries_to_backup[@]+"${entries_to_backup[@]}"}; do
        if [[ -e "${prefix}/${item}" ]]; then
            TXN_PENDING_BACKUP="${item}"
            if mv -T -- "${prefix}/${item}" "${BACKUP_IN_PREFIX}/${item}"; then
                TXN_BACKED_UP+=("${item}")
                TXN_PENDING_BACKUP=""
            else
                if [[ -e "${BACKUP_IN_PREFIX}/${item}" || -L "${BACKUP_IN_PREFIX}/${item}" ]]; then
                    TXN_BACKED_UP+=("${item}")
                fi
                TXN_PENDING_BACKUP=""
                swap_failed=1
                fail_reason="failed to back up existing managed entry '${item}'"
                break
            fi
        fi
    done

    # Step B: Activate new managed entries + new marker (asserting destination absence before exact-target move)
    if [[ "${swap_failed}" -eq 0 ]]; then
        for item in "${MANAGED_ITEMS[@]}" "${MARKER_FILE_NAME}"; do
            if [[ -e "${prefix}/${item}" || -L "${prefix}/${item}" ]]; then
                swap_failed=1
                fail_reason="unexpected destination already present before activating '${item}'"
                break
            fi
            TXN_PENDING_ACTIVATE="${item}"
            if mv -T -- "${STAGE_IN_PREFIX}/${item}" "${prefix}/${item}"; then
                TXN_ACTIVATED+=("${item}")
                TXN_PENDING_ACTIVATE=""
            else
                if [[ -e "${prefix}/${item}" || -L "${prefix}/${item}" ]]; then
                    TXN_ACTIVATED+=("${item}")
                fi
                TXN_PENDING_ACTIVATE=""
                swap_failed=1
                fail_reason="failed to activate managed entry '${item}'"
                break
            fi
        done
    fi

    # Step C: Bounded post-activation --version verification BEFORE committing or deleting backup (I02, CT1-21)
    if [[ "${swap_failed}" -eq 0 ]]; then
        if ! activated_ver="$(verify_version_output "${prefix}/bin/specbank" "${expected_tag}")"; then
            swap_failed=1
            fail_reason="post-activation --version verification failed for '${prefix}/bin/specbank'"
        fi
    fi

    if [[ "${swap_failed}" -ne 0 ]]; then
        if rollback_swap; then
            release_prefix_lock 0
            if [[ -n "${CREATED_PREFIX_PATH}" && -d "${CREATED_PREFIX_PATH}" ]]; then
                rmdir -- "${CREATED_PREFIX_PATH}" 2>/dev/null && CREATED_PREFIX_PATH="" || true
            fi
            die "${fail_reason}; previous installation state verified and restored"
        else
            release_prefix_lock 0
            printf 'specbank-install: error: %s; ROLLBACK INCOMPLETE — manual recovery required!\n' "${fail_reason}" >&2
            printf 'specbank-install: error: preserved backup directory: %s\n' "${BACKUP_IN_PREFIX}" >&2
            printf 'specbank-install: error: preserved stage directory:  %s\n' "${STAGE_IN_PREFIX}" >&2
            printf 'specbank-install: error: transaction record:         %s\n' "${TXN_FILE}" >&2
            local re
            for re in ${ROLLBACK_ERRORS[@]+"${ROLLBACK_ERRORS[@]}"}; do
                printf 'specbank-install: error:   rollback detail: %s\n' "${re}" >&2
            done
            exit 2
        fi
    fi

    # Step D: Commit succeeded — flush prefix state best-effort, record committed before cleanup (CT1-14, W5R2-S1-03)
    sync -- "${prefix}" 2>/dev/null || sync 2>/dev/null || true
    TXN_COMMITTED=1
    TXN_ACTIVE=0
    CREATED_PREFIX_PATH=""
    INSTALLED_VERSION="${activated_ver}"

    if [[ -n "${TXN_FILE}" && -e "${TXN_FILE}" ]]; then
        if rm -f -- "${TXN_FILE}" 2>/dev/null; then
            TXN_FILE=""
        else
            CLEANUP_WARNINGS+=("could not remove transaction record '${TXN_FILE}'")
        fi
    fi
    if [[ -n "${BACKUP_IN_PREFIX}" && -e "${BACKUP_IN_PREFIX}" ]]; then
        if rm -rf -- "${BACKUP_IN_PREFIX}" 2>/dev/null; then
            BACKUP_IN_PREFIX=""
        else
            CLEANUP_WARNINGS+=("could not remove backup directory '${BACKUP_IN_PREFIX}'")
        fi
    fi
    if [[ -n "${STAGE_IN_PREFIX}" && -e "${STAGE_IN_PREFIX}" ]]; then
        if rm -rf -- "${STAGE_IN_PREFIX}" 2>/dev/null; then
            STAGE_IN_PREFIX=""
        else
            CLEANUP_WARNINGS+=("could not remove staging directory '${STAGE_IN_PREFIX}'")
        fi
    fi
    release_prefix_lock 1
}

main() {
    trap cleanup EXIT
    trap 'on_signal INT 130' INT
    trap 'on_signal TERM 143' TERM
    trap 'on_signal HUP 129' HUP

    parse_args "$@"
    check_platform
    require_cmd curl
    require_cmd gzip
    require_cmd tar
    require_cmd awk
    require_cmd head
    require_cmd mktemp
    require_cmd find
    require_cmd timeout
    require_cmd flock
    if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
        die "required checksum tool not found on PATH: install sha256sum or shasum"
    fi
    check_gnu_tools

    PREFIX="$(validate_prefix "${PREFIX}")" || exit 1
    if [[ -z "${PREFIX}" || "${PREFIX}" != /* ]]; then
        die "resolved --prefix is empty or not absolute"
    fi

    # Pre-flight ownership check BEFORE any network call or filesystem mutation (I01)
    assert_prefix_ownership "${PREFIX}" 0 >/dev/null || exit 1

    if [[ "${VERSION_EXPLICIT}" -eq 1 || -n "${VERSION}" ]]; then
        VERSION="$(validate_and_normalize_tag "${VERSION}")" || exit 1
    else
        info "resolving latest release from ${REPO_URL}..."
        VERSION="$(resolve_latest_tag)" || exit 1
    fi

    local expected_root="specbank-${VERSION}-${TARGET_TRIPLE}"
    local archive_name="${expected_root}.tar.gz"
    local base_url="${REPO_URL}/releases/download/${VERSION}"

    TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/specbank-install.XXXXXX")"
    chmod 0700 "${TMP_DIR}"

    local archive_path="${TMP_DIR}/${archive_name}"
    local sums_path="${TMP_DIR}/SHA256SUMS.txt"

    info "downloading ${archive_name} and SHA256SUMS.txt (${VERSION})..."
    download_https "${base_url}/SHA256SUMS.txt" "${sums_path}" "${MAX_CHECKSUMS_BYTES}"
    download_https "${base_url}/${archive_name}" "${archive_path}" "${MAX_ARCHIVE_BYTES}"

    verify_sha256 "${sums_path}" "${archive_name}" "${TMP_DIR}"
    inspect_and_extract_tar "${archive_path}" "${expected_root}" "${TMP_DIR}/stage"

    local extracted_root="${TMP_DIR}/stage/${expected_root}"
    verify_version_output "${extracted_root}/bin/specbank" "${VERSION}" >/dev/null

    install_managed_payload "${extracted_root}" "${PREFIX}" "${VERSION}"
    local installed_ver="${INSTALLED_VERSION}"

    local bin_dir="${PREFIX}/bin"
    local exe_path="${PREFIX}/bin/specbank"
    local lib_path="${PREFIX}/lib/libspecbank_ffi.so"
    local py_sdk="${PREFIX}/sdk/python"
    local node_sdk="${PREFIX}/sdk/node/specbank.mjs"
    local state_example="${PREFIX}/state"

    local q_bin q_exe q_lib q_py q_state
    q_bin="$(sh_quote "${bin_dir}")"
    q_exe="$(sh_quote "${exe_path}")"
    q_lib="$(sh_quote "${lib_path}")"
    q_py="$(sh_quote "${py_sdk}")"
    q_state="$(sh_quote "${state_example}")"

    printf '\n'
    info "installed ${installed_ver} to ${PREFIX}"
    printf '\nPlain paths (for other shells or tools):\n'
    printf '  Prefix:       %s\n' "${PREFIX}"
    printf '  CLI binary:   %s\n' "${exe_path}"
    printf '  FFI library:  %s\n' "${lib_path}"
    printf '  Python SDK:   %s\n' "${py_sdk}"
    printf '  Node ESM SDK: %s\n' "${node_sdk}"
    printf '\nNext steps (Bash/Zsh — session-only; add to ~/.bashrc or ~/.zshrc to persist):\n'
    if [[ "${bin_dir}" == *:* ]]; then
        printf '  1. Prefix contains ":" (POSIX PATH separator); invoke directly or set SPECBANK_BIN:\n'
        printf '       export SPECBANK_BIN=%s\n' "${q_exe}"
    else
        printf '  1. Add SpecBank to PATH:\n'
        printf '       export PATH=%s:"$PATH"\n' "${q_bin}"
    fi
    if [[ "${py_sdk}" == *:* ]]; then
        printf '  2. Optional Python SDK (prefix contains ":" so avoid PYTHONPATH; pass path as one argument):\n'
        printf "       python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import specbank; print(specbank.__file__)' %s\n" "${q_py}"
        printf '       export SPECBANK_BIN=%s\n' "${q_exe}"
        printf '       export SPECBANK_FFI_DLL=%s\n' "${q_lib}"
    else
        printf '  2. Optional Python SDK (preserves existing PYTHONPATH):\n'
        printf '       export PYTHONPATH=%s"${PYTHONPATH:+:$PYTHONPATH}"\n' "${q_py}"
        printf '       export SPECBANK_BIN=%s\n' "${q_exe}"
        printf '       export SPECBANK_FFI_DLL=%s\n' "${q_lib}"
    fi
    printf '  3. Quick version check (needs no compiler):\n'
    printf '       %s --version\n' "${q_exe}"
    printf '  4. Example read-only status/eval against an existing state directory:\n'
    printf '       %s --state %s --json status\n' "${q_exe}" "${q_state}"
    printf '\nNote: Version check needs no compiler. Evaluating without LLVM requires an existing compatible state;\n'
    printf '      `init`/`build`/`heal` require LLVM Clang 20+ and `wasm-ld`.\n'
    printf '      Python/Node SDK examples need Python 3.10+ / Node 22+.\n'
    printf '      SHA256SUMS.txt is fetched from the same GitHub Release; for independent provenance verification,\n'
    printf '      check the release attestation with `gh attestation verify`.\n'

    if [[ "${#CLEANUP_WARNINGS[@]}" -gt 0 ]]; then
        printf '\n' >&2
        warn "${installed_ver} IS committed and active at '${PREFIX}', but post-commit cleanup left temporary item(s) behind (remove manually; do NOT re-run activation):"
        local cw
        for cw in "${CLEANUP_WARNINGS[@]}"; do
            warn "  ${cw}"
        done
    fi
}

if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
    main "$@"
fi
