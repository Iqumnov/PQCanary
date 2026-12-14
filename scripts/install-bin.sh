#!/usr/bin/env sh
# ==============================================================================
# PQCanary Universal Standalone Binary Installer (POSIX sh compatible)
# Usage: curl -sSf https://raw.githubusercontent.com/Iqumnov/PQCanary/main/scripts/install-bin.sh | sh
# ==============================================================================
set -eu

GITHUB_REPO="Iqumnov/PQCanary"
BINARY_NAME="pqcanary"

# Text Formatting
BOLD="$(tput bold 2>/dev/null || printf '')"
GREEN="$(tput setaf 2 2>/dev/null || printf '')"
YELLOW="$(tput setaf 3 2>/dev/null || printf '')"
RED="$(tput setaf 1 2>/dev/null || printf '')"
BLUE="$(tput setaf 4 2>/dev/null || printf '')"
RESET="$(tput sgr0 2>/dev/null || printf '')"

info() {
    printf "%s==>%s %s%s%s\n" "${BLUE}" "${RESET}" "${BOLD}" "$*" "${RESET}"
}

success() {
    printf "%s==>%s %s%s%s\n" "${GREEN}" "${RESET}" "${BOLD}" "$*" "${RESET}"
}

warn() {
    printf "%sWARN:%s %s\n" "${YELLOW}" "${RESET}" "$*" >&2
}

error() {
    printf "%sERROR:%s %s\n" "${RED}" "${RESET}" "$*" >&2
    exit 1
}

# 1. Detect Operating System
OS="$(uname -s)"
BIN_EXT=""
case "${OS}" in
    Linux*)               PLATFORM="linux" ;;
    Darwin*)              PLATFORM="darwin" ;;
    MINGW*|MSYS*|CYGWIN*) PLATFORM="windows"; BIN_EXT=".exe" ;;
    *)                    error "Unsupported operating system: ${OS}" ;;
esac

# 2. Detect CPU Architecture
ARCH="$(uname -m)"
case "${ARCH}" in
    x86_64|amd64)   ARCH="x86_64" ;;
    aarch64|arm64)  ARCH="aarch64" ;;
    *)              error "Unsupported architecture: ${ARCH}. Supported architectures: x86_64, aarch64." ;;
esac

# 3. Detect C Standard Library (musl vs glibc on Linux)
LIBC_SUFFIX=""
if [ "${PLATFORM}" = "linux" ]; then
    IS_MUSL=false
    if ldd --version 2>&1 | grep -iq "musl"; then
        IS_MUSL=true
    elif ls -d /lib/ld-musl* >/dev/null 2>&1; then
        IS_MUSL=true
    elif [ -f /etc/os-release ] && grep -iqE "void|alpine" /etc/os-release; then
        if ! command -v getconf >/dev/null 2>&1 || ! getconf GNU_LIBC_VERSION >/dev/null 2>&1; then
            IS_MUSL=true
        fi
    fi

    if [ "${IS_MUSL}" = true ]; then
        LIBC_SUFFIX="-musl"
        info "Detected musl-based Linux environment (Void Linux musl / Alpine)."
    else
        info "Detected glibc-based Linux environment."
    fi
fi

# 4. Resolve & Validate Version
VERSION="${PQCANARY_VERSION:-latest}"
case "${VERSION}" in
    latest)
        ASSET_VER="v0.1.4"
        info "Resolving latest release of PQCanary from ${GITHUB_REPO}..."
        DOWNLOAD_BASE_URL="https://github.com/${GITHUB_REPO}/releases/latest/download"
        FALLBACK_DIRECT_URL="https://github.com/${GITHUB_REPO}/releases/latest/download/pqcanary-linux-x64-cli"
        ;;
    v[0-9]*)
        if ! printf '%s' "${VERSION}" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9._-]+)?$'; then
            error "Invalid PQCANARY_VERSION '${VERSION}'. Expected 'latest' or semver tag like 'v0.1.4'."
        fi
        ASSET_VER="${VERSION}"
        info "Resolving release ${VERSION} of PQCanary from ${GITHUB_REPO}..."
        DOWNLOAD_BASE_URL="https://github.com/${GITHUB_REPO}/releases/download/${VERSION}"
        FALLBACK_DIRECT_URL="https://github.com/${GITHUB_REPO}/releases/download/${VERSION}/pqcanary-linux-x64-cli"
        ;;
    *)
        error "Invalid PQCANARY_VERSION '${VERSION}'. Expected 'latest' or semver tag like 'v0.1.4'."
        ;;
esac

# 5. Construct Target Triple / Release Asset Name Candidates
if [ "${PLATFORM}" = "darwin" ]; then
    if [ "${ARCH}" = "aarch64" ]; then
        CANDIDATES="pqcanary-darwin-arm64.tar.gz pqcanary-${ASSET_VER}-aarch64-apple-darwin.tar.gz pqcanary-darwin-aarch64.tar.gz"
    else
        CANDIDATES="pqcanary-darwin-x86_64.tar.gz pqcanary-${ASSET_VER}-x86_64-apple-darwin.tar.gz"
    fi
elif [ "${PLATFORM}" = "windows" ]; then
    CANDIDATES="pqcanary-windows-x86_64.zip pqcanary-${ASSET_VER}-x86_64-pc-windows-msvc.zip"
else
    if [ "${ARCH}" = "x86_64" ]; then
        if [ -n "${LIBC_SUFFIX}" ]; then
            CANDIDATES="pqcanary-linux-x86_64-musl.tar.gz pqcanary-${ASSET_VER}-x86_64-unknown-linux-musl.tar.gz pqcanary-linux-x86_64.tar.gz"
        else
            CANDIDATES="pqcanary-linux-x86_64.tar.gz pqcanary-${ASSET_VER}-x86_64-unknown-linux-gnu.tar.gz pqcanary-linux-x86_64-musl.tar.gz"
        fi
    else
        CANDIDATES="pqcanary-linux-aarch64.tar.gz pqcanary-${ASSET_VER}-aarch64-unknown-linux-musl.tar.gz"
    fi
fi

TEMP_DIR="$(mktemp -d -t pqcanary-install.XXXXXX)"
cleanup() {
    rm -rf "${TEMP_DIR}"
}
trap cleanup EXIT INT TERM

download() {
    dl_url="$1"
    dl_dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl --proto '=https' --tlsv1.2 -fSL --retry 3 --progress-bar "${dl_url}" -o "${dl_dest}"
    elif command -v wget >/dev/null 2>&1; then
        wget --https-only --secure-protocol=TLSv1_2 -q --show-progress -O "${dl_dest}" "${dl_url}"
    else
        error "Neither curl nor wget is available. Please install one of them."
    fi
}

verify_sha256() {
    file_path="$1"
    asset_name="$2"
    if [ "${PQCANARY_SKIP_CHECKSUM:-0}" = "1" ]; then
        warn "Skipping SHA-256 verification because PQCANARY_SKIP_CHECKSUM=1 was set."
        return 0
    fi
    sums_path="${TEMP_DIR}/SHA256SUMS.txt"
    if ! download "${DOWNLOAD_BASE_URL}/SHA256SUMS.txt" "${sums_path}" 2>/dev/null; then
        error "Could not fetch SHA256SUMS.txt for integrity verification. Set PQCANARY_SKIP_CHECKSUM=1 only if you explicitly accept unverified downloads."
    fi
    expected_hash="$(awk -v target="${asset_name}" '$2 == target || $2 == ("*" target) || $2 == ("./" target) { print $1; exit }' "${sums_path}")"
    if [ -z "${expected_hash}" ]; then
        error "Asset '${asset_name}' not found in SHA256SUMS.txt."
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        actual_hash="$(sha256sum "${file_path}" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual_hash="$(shasum -a 256 "${file_path}" | awk '{print $1}')"
    elif command -v openssl >/dev/null 2>&1; then
        actual_hash="$(openssl dgst -sha256 "${file_path}" | awk '{print $NF}')"
    else
        error "No SHA-256 tool (sha256sum, shasum, or openssl) available to verify download integrity."
    fi
    if [ "${actual_hash}" != "${expected_hash}" ]; then
        error "SHA-256 checksum mismatch for ${asset_name}! Expected ${expected_hash}, got ${actual_hash}."
    fi
    success "Verified SHA-256 checksum for ${asset_name}."
}

DOWNLOAD_SUCCESS=false
ASSET_FILE=""
DOWNLOAD_FILE=""
for CANDIDATE in ${CANDIDATES}; do
    CANDIDATE_PATH="${TEMP_DIR}/${CANDIDATE}"
    info "Attempting download of ${CANDIDATE}..."
    if download "${DOWNLOAD_BASE_URL}/${CANDIDATE}" "${CANDIDATE_PATH}" 2>/dev/null; then
        verify_sha256 "${CANDIDATE_PATH}" "${CANDIDATE}"
        DOWNLOAD_FILE="${CANDIDATE_PATH}"
        ASSET_FILE="${CANDIDATE}"
        DOWNLOAD_SUCCESS=true
        break
    fi
done

if [ "${DOWNLOAD_SUCCESS}" = false ]; then
    if [ "${PLATFORM}" = "linux" ] && [ "${ARCH}" = "x86_64" ]; then
        warn "Primary archives not found on release. Attempting fallback Linux x86_64 CLI binary..."
        if download "${FALLBACK_DIRECT_URL}" "${TEMP_DIR}/${BINARY_NAME}"; then
            verify_sha256 "${TEMP_DIR}/${BINARY_NAME}" "pqcanary-linux-x64-cli"
            chmod +x "${TEMP_DIR}/${BINARY_NAME}"
        else
            error "Failed to download release asset from https://github.com/${GITHUB_REPO}/releases."
        fi
    else
        error "Failed to download release archive for ${PLATFORM}/${ARCH} from https://github.com/${GITHUB_REPO}/releases."
    fi
fi

# Unpack Archive if downloaded
if [ -n "${DOWNLOAD_FILE}" ] && [ -f "${DOWNLOAD_FILE}" ]; then
    info "Extracting binaries..."
    case "${ASSET_FILE}" in
        *.tar.gz) tar -xzf "${DOWNLOAD_FILE}" -C "${TEMP_DIR}" ;;
        *.zip)    unzip -q "${DOWNLOAD_FILE}" -d "${TEMP_DIR}" ;;
    esac
fi

# Locate primary binary
EXTRACTED_BIN="$(find "${TEMP_DIR}" -type f \( -name "${BINARY_NAME}" -o -name "${BINARY_NAME}.exe" \) 2>/dev/null | head -n 1 || true)"
if [ -z "${EXTRACTED_BIN}" ] || [ ! -f "${EXTRACTED_BIN}" ]; then
    error "Could not find '${BINARY_NAME}' binary in downloaded archive."
fi

# 6. Determine Install Destination
USE_SUDO=false
if [ -n "${PQCANARY_INSTALL_DIR:-}" ]; then
    INSTALL_DIR="${PQCANARY_INSTALL_DIR}"
    mkdir -p "${INSTALL_DIR}"
elif [ "${PQCANARY_NO_SUDO:-0}" = "1" ]; then
    INSTALL_DIR="${HOME}/.local/bin"
    mkdir -p "${INSTALL_DIR}"
elif [ -w "/usr/local/bin" ]; then
    INSTALL_DIR="/usr/local/bin"
elif [ "$(id -u)" -eq 0 ]; then
    INSTALL_DIR="/usr/local/bin"
    mkdir -p "${INSTALL_DIR}"
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    INSTALL_DIR="/usr/local/bin"
    USE_SUDO=true
else
    INSTALL_DIR="${HOME}/.local/bin"
    mkdir -p "${INSTALL_DIR}"
fi

TARGET_PATH="${INSTALL_DIR}/${BINARY_NAME}${BIN_EXT}"
info "Installing ${BINARY_NAME}${BIN_EXT} to ${TARGET_PATH}..."
if [ "${USE_SUDO}" = true ]; then
    sudo mkdir -p "${INSTALL_DIR}"
    sudo install -m 755 "${EXTRACTED_BIN}" "${TARGET_PATH}"
else
    mkdir -p "${INSTALL_DIR}"
    install -m 755 "${EXTRACTED_BIN}" "${TARGET_PATH}"
fi

# Locate and install companion MCP server if present in archive
EXTRACTED_MCP="$(find "${TEMP_DIR}" -type f \( -name "pqcanary-mcp" -o -name "pqcanary-mcp.exe" \) 2>/dev/null | head -n 1 || true)"
if [ -n "${EXTRACTED_MCP}" ] && [ -f "${EXTRACTED_MCP}" ]; then
    MCP_TARGET_PATH="${INSTALL_DIR}/pqcanary-mcp${BIN_EXT}"
    info "Installing Model Context Protocol daemon to ${MCP_TARGET_PATH}..."
    if [ "${USE_SUDO}" = true ]; then
        sudo install -m 755 "${EXTRACTED_MCP}" "${MCP_TARGET_PATH}"
    else
        install -m 755 "${EXTRACTED_MCP}" "${MCP_TARGET_PATH}"
    fi
    success "Installed Model Context Protocol daemon: ${MCP_TARGET_PATH}"
fi

# 7. Verification & Path Advice
case ":${PATH}:" in
    *:"${INSTALL_DIR}":*) ;;
    *)
        warn "${INSTALL_DIR} is not currently in your system PATH."
        CURRENT_SHELL="$(basename "${SHELL:-sh}")"
        case "${CURRENT_SHELL}" in
            zsh)  PROFILE_FILE="${HOME}/.zshrc" ;;
            fish) PROFILE_FILE="${HOME}/.config/fish/config.fish" ;;
            *)    PROFILE_FILE="${HOME}/.bashrc" ;;
        esac
        printf "\nAdd the following line to your %s:\n" "${PROFILE_FILE}"
        if [ "${CURRENT_SHELL}" = "fish" ]; then
            printf "  fish_add_path %s\n\n" "${INSTALL_DIR}"
        else
            printf "  export PATH=\"%s:\$PATH\"\n\n" "${INSTALL_DIR}"
        fi
        ;;
esac

if command -v "${BINARY_NAME}" >/dev/null 2>&1; then
    INSTALLED_VER="$("${BINARY_NAME}" --version 2>/dev/null || echo "v0.1.4")"
    success "PQCanary core CLI installed successfully: ${INSTALLED_VER}"
else
    success "PQCanary binary installed at ${TARGET_PATH}"
fi

if command -v "pqcanary-mcp" >/dev/null 2>&1 || [ -f "${INSTALL_DIR}/pqcanary-mcp${BIN_EXT}" ]; then
    success "PQCanary MCP server installed (ready for Claude Desktop & Cursor)"
fi

printf "\n%sQuick Start Commands:%s\n" "${BOLD}" "${RESET}"
printf "  pqcanary scan .                    # Audit current repository\n"
printf "  pqcanary cbom . -o cbom.json       # Generate CycloneDX 1.7 CBOM\n"
printf "  pqcanary probe target:443          # Probe live endpoint for ML-KEM\n"
printf "  pqcanary serve --port 8080         # Launch background REST daemon\n"
printf "  pqcanary-mcp                       # Launch MCP server for AI IDEs\n"
printf "  pqcanary --help                    # Explore all 57 security commands\n\n"
