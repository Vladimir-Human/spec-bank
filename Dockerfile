# syntax=docker/dockerfile:1
# SpecBank v0.2.1 — Multi-stage container image (Ubuntu 24.04 + LLVM Clang 20 / LLD 20 + Python 3 + Node.js 24)
#
# Targets:
#   - runtime (default): Minimal non-root image with compiled `specbank`, `libspecbank_ffi.so`,
#                        built-in pilots, attack fixtures, C headers, Python/Node SDKs, and Clang 20 + wasm-ld.
#   - dev:               Full development image (adds Rust >= 1.97.0, rustfmt, clippy, clangd-20, git, build-essential)
#                        used by `.devcontainer/devcontainer.json` for VS Code / GitHub Codespaces.
#
# Quick usage:
#   docker build -t specbank:0.2.1 .
#   docker run --rm specbank:0.2.1 --version
#
#   # Disposable smoke run (--rm with no volume discards state on exit):
#   docker run --rm specbank:0.2.1 --json init ru-price-normalizer --from good
#
#   # Persistent state across runs using one named volume (owned by runtime UID 1000):
#   docker run --rm -v specbank-state:/opt/specbank/state specbank:0.2.1 \
#     --state /opt/specbank/state --json init ru-price-normalizer --from good
#   docker run --rm -v specbank-state:/opt/specbank/state specbank:0.2.1 \
#     --state /opt/specbank/state --json status

# ------------------------------------------------------------------------------
# Stage 1: Base runtime + C99-to-WASM compiler toolchain (LLVM 20, Python 3, Node 24)
# ------------------------------------------------------------------------------
# Multi-arch official Ubuntu 24.04 OCI index (linux/amd64 + linux/arm64/v8) pinned by manifest digest
FROM ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18 AS base

ARG DEBIAN_FRONTEND=noninteractive
# Primary GPG fingerprint of https://apt.llvm.org/llvm-snapshot.gpg.key (Sylvestre Ledru / Debian LLVM)
ARG LLVM_APT_FPR=6084F3CF814B57C1CF12EFD515CF4D18AF4F7421
# Pinned Node.js 24 LTS release (SDK requires Node >= 22; CI validates Node 24)
ARG NODE_VERSION=24.24.0
ARG NODE_SHA256_AMD64=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
ARG NODE_SHA256_ARM64=1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31

ENV PATH="/usr/lib/llvm-20/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    SPECBANK_CLANG=/usr/lib/llvm-20/bin/clang \
    PYTHONUTF8=1

# Install Python 3 and LLVM clang-20 + lld-20 from apt.llvm.org with fail-closed GPG keyring verification
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        gnupg \
        python3 \
        xz-utils; \
    gpg_tmp="$(mktemp -d)"; \
    chmod 0700 "${gpg_tmp}"; \
    mkdir -p "${gpg_tmp}/gnupg" /usr/share/keyrings; \
    chmod 0700 "${gpg_tmp}/gnupg"; \
    curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 --max-filesize 65536 -fsSL \
        https://apt.llvm.org/llvm-snapshot.gpg.key \
        -o "${gpg_tmp}/llvm-snapshot.gpg.key"; \
    GNUPGHOME="${gpg_tmp}/gnupg" gpg --batch --import "${gpg_tmp}/llvm-snapshot.gpg.key"; \
    GNUPGHOME="${gpg_tmp}/gnupg" gpg --batch --list-keys --with-colons \
        > "${gpg_tmp}/list-keys.colons"; \
    primary_fprs="$(awk -F: '$1 == "pub" { pubs++; want=1; next } $1 == "fpr" && want { print $10; want=0 } END { if (pubs != 1 || want != 0) exit 1 }' \
        "${gpg_tmp}/list-keys.colons")"; \
    test "${primary_fprs}" = "${LLVM_APT_FPR}"; \
    GNUPGHOME="${gpg_tmp}/gnupg" gpg --batch --output /usr/share/keyrings/llvm-archive-keyring.gpg --export "${LLVM_APT_FPR}"; \
    chmod 0644 /usr/share/keyrings/llvm-archive-keyring.gpg; \
    GNUPGHOME="${gpg_tmp}/gnupg" gpg --batch --show-keys --with-colons /usr/share/keyrings/llvm-archive-keyring.gpg \
        > "${gpg_tmp}/show-keys.colons"; \
    exported_fprs="$(awk -F: '$1 == "pub" { pubs++; want=1; next } $1 == "fpr" && want { print $10; want=0 } END { if (pubs != 1 || want != 0) exit 1 }' \
        "${gpg_tmp}/show-keys.colons")"; \
    test "${exported_fprs}" = "${LLVM_APT_FPR}"; \
    GNUPGHOME="${gpg_tmp}/gnupg" gpgconf --kill all >/dev/null 2>&1 || true; \
    rm -rf "${gpg_tmp}"; \
    printf '%s\n' \
        'deb [signed-by=/usr/share/keyrings/llvm-archive-keyring.gpg] https://apt.llvm.org/noble/ llvm-toolchain-noble-20 main' \
        > /etc/apt/sources.list.d/llvm-20.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends clang-20 lld-20; \
    /usr/lib/llvm-20/bin/clang --version; \
    /usr/lib/llvm-20/bin/wasm-ld --version; \
    rm -rf /var/lib/apt/lists/*

# Install pinned Node.js 24 binary tarball with fail-closed SHA-256 verification (amd64 & arm64)
RUN set -eux; \
    deb_arch="$(dpkg --print-architecture)"; \
    case "${deb_arch}" in \
        amd64) node_arch="x64";   node_sha="${NODE_SHA256_AMD64}" ;; \
        arm64) node_arch="arm64"; node_sha="${NODE_SHA256_ARM64}" ;; \
        *) echo "Unsupported architecture: ${deb_arch}" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 --max-filesize 67108864 -fsSL \
        "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${node_arch}.tar.xz" \
        -o /tmp/node.tar.xz; \
    printf '%s  %s\n' "${node_sha}" /tmp/node.tar.xz | sha256sum --check --strict -; \
    tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --no-same-owner; \
    rm -f /tmp/node.tar.xz; \
    node --version; \
    python3 --version

# ------------------------------------------------------------------------------
# Stage 2: Development environment (Dev Containers / Codespaces + Rust builder base)
# ------------------------------------------------------------------------------
FROM base AS dev

ARG DEBIAN_FRONTEND=noninteractive
# Cargo.toml + wasmtime 51.0.1 require Rust >= 1.97.0 (edition 2024)
ARG RUST_VERSION=1.100.1
ARG RUSTUP_VERSION=1.29.3
ARG RUSTUP_SHA256_AMD64=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
ARG RUSTUP_SHA256_ARM64=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282

# Keep Rust toolchain read-only in /usr/local/rustup + /usr/local/cargo-bin.
# CARGO_HOME is intentionally unset so Cargo defaults to writable $HOME/.cargo (works across non-1000 UID remaps).
ENV RUSTUP_HOME=/usr/local/rustup \
    PATH=/usr/local/cargo-bin/bin:/usr/lib/llvm-20/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        build-essential \
        clangd-20 \
        git \
        pkg-config \
        python3-venv; \
    /usr/lib/llvm-20/bin/clangd --version; \
    rm -rf /var/lib/apt/lists/*; \
    deb_arch="$(dpkg --print-architecture)"; \
    case "${deb_arch}" in \
        amd64) rustup_triple="x86_64-unknown-linux-gnu";  rustup_sha="${RUSTUP_SHA256_AMD64}" ;; \
        arm64) rustup_triple="aarch64-unknown-linux-gnu"; rustup_sha="${RUSTUP_SHA256_ARM64}" ;; \
        *) echo "Unsupported architecture: ${deb_arch}" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 --max-filesize 33554432 -fsSL \
        "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${rustup_triple}/rustup-init" \
        -o /tmp/rustup-init; \
    printf '%s  %s\n' "${rustup_sha}" /tmp/rustup-init | sha256sum --check --strict -; \
    chmod 0755 /tmp/rustup-init; \
    CARGO_HOME=/usr/local/cargo-bin /tmp/rustup-init -y \
        --no-modify-path \
        --profile minimal \
        --default-toolchain "${RUST_VERSION}" \
        --component rustfmt \
        --component clippy; \
    rm -f /tmp/rustup-init; \
    chmod -R a+rX,go-w /usr/local/rustup /usr/local/cargo-bin; \
    rustc --version; \
    cargo --version

# Replace Ubuntu 24.04's default UID 1000 `ubuntu` user with non-root `specbank` (UID/GID 1000).
# Keep /usr/local/rustup and /usr/local/cargo-bin root-owned read-only; writable Cargo cache lives in $HOME/.cargo.
RUN set -eux; \
    if id -u ubuntu >/dev/null 2>&1; then userdel -r ubuntu; fi; \
    groupdel ubuntu 2>/dev/null || true; \
    groupadd --gid 1000 specbank; \
    useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash specbank; \
    mkdir -p /workspace /home/specbank/.cargo/bin; \
    chown -R specbank:specbank /workspace /home/specbank/.cargo

USER specbank
WORKDIR /workspace

# ------------------------------------------------------------------------------
# Stage 3: Workspace release build (specbank binary + libspecbank_ffi.so cdylib)
# ------------------------------------------------------------------------------
FROM dev AS builder

USER root
RUN mkdir -p /build && chown specbank:specbank /build
USER specbank
WORKDIR /build

COPY --chown=specbank:specbank Cargo.toml Cargo.lock build.rs LICENSE THIRD_PARTY_NOTICES.md README.md ./
COPY --chown=specbank:specbank crates ./crates
COPY --chown=specbank:specbank src ./src
COPY --chown=specbank:specbank include ./include
COPY --chown=specbank:specbank templates ./templates
COPY --chown=specbank:specbank web ./web
COPY --chown=specbank:specbank pilots ./pilots
COPY --chown=specbank:specbank fixtures ./fixtures
COPY --chown=specbank:specbank sdk ./sdk

RUN set -eux; \
    cargo build --release --workspace --locked; \
    test -x target/release/specbank; \
    test -f target/release/libspecbank_ffi.so; \
    target/release/specbank --version; \
    find sdk pilots fixtures \( -name '__pycache__' -o -name 'node_modules' -o -name '.venv' -o -name '.pytest_cache' \) -type d -prune -exec rm -rf {} +; \
    find sdk pilots fixtures \( -name '*.pyc' -o -name '*.pyo' \) -type f -delete

# ------------------------------------------------------------------------------
# Stage 4: Hardened non-root runtime image (default target)
# ------------------------------------------------------------------------------
FROM base AS runtime

LABEL org.opencontainers.image.title="SpecBank" \
      org.opencontainers.image.description="Fail-closed dual-bank WebAssembly sandbox for deterministic freestanding C99 slots" \
      org.opencontainers.image.url="https://github.com/Vladimir-Human/spec-bank" \
      org.opencontainers.image.source="https://github.com/Vladimir-Human/spec-bank" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="0.2.1"

# Create non-root user `specbank` and writable state/workspace directories; keep /opt/specbank payload root-owned
RUN set -eux; \
    if id -u ubuntu >/dev/null 2>&1; then userdel -r ubuntu; fi; \
    groupdel ubuntu 2>/dev/null || true; \
    groupadd --gid 1000 specbank; \
    useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash specbank; \
    mkdir -p /opt/specbank/bin /opt/specbank/lib /opt/specbank/include /opt/specbank/state /workspace; \
    chown specbank:specbank /opt/specbank/state /workspace

COPY --from=builder --chown=0:0 /build/target/release/specbank /opt/specbank/bin/specbank
COPY --from=builder --chown=0:0 /build/target/release/libspecbank_ffi.so /opt/specbank/lib/libspecbank_ffi.so
COPY --from=builder --chown=0:0 /build/include/specbank_embed.h /build/include/slot_abi.h /opt/specbank/include/
COPY --from=builder --chown=0:0 /build/sdk/python/pyproject.toml /opt/specbank/sdk/python/pyproject.toml
COPY --from=builder --chown=0:0 \
     /build/sdk/python/specbank/__init__.py \
     /build/sdk/python/specbank/client.py \
     /build/sdk/python/specbank/_ffi.py \
     /build/sdk/python/specbank/_wire.py \
     /opt/specbank/sdk/python/specbank/
COPY --from=builder --chown=0:0 \
     /build/sdk/node/package.json \
     /build/sdk/node/specbank.mjs \
     /opt/specbank/sdk/node/
COPY --from=builder --chown=0:0 /build/pilots /opt/specbank/pilots
COPY --from=builder --chown=0:0 /build/fixtures /opt/specbank/fixtures
COPY --from=builder --chown=0:0 /build/LICENSE /build/THIRD_PARTY_NOTICES.md /build/README.md /opt/specbank/

RUN chmod 0755 /opt/specbank/bin/specbank /opt/specbank/lib/libspecbank_ffi.so \
    && chmod -R a+rX,go-w /opt/specbank/include /opt/specbank/sdk /opt/specbank/pilots /opt/specbank/fixtures \
    && chmod 0644 /opt/specbank/LICENSE /opt/specbank/THIRD_PARTY_NOTICES.md /opt/specbank/README.md

# Node.js ESM SDK: import directly from /opt/specbank/sdk/node/specbank.mjs (native ESM ignores NODE_PATH).
ENV PATH="/opt/specbank/bin:/usr/lib/llvm-20/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    SPECBANK_CLANG="/usr/lib/llvm-20/bin/clang" \
    SPECBANK_BIN="/opt/specbank/bin/specbank" \
    SPECBANK_FFI_DLL="/opt/specbank/lib/libspecbank_ffi.so" \
    SPECBANK_NODE_SDK="/opt/specbank/sdk/node/specbank.mjs" \
    PYTHONPATH="/opt/specbank/sdk/python" \
    PYTHONUTF8="1"

# Note: `specbank ui` binds 127.0.0.1:7317 (loopback-only) by design for DNS-rebinding/CSRF safety.
# No generic HEALTHCHECK: this is a short-lived CLI image (keep --version in image smoke tests).
USER specbank
WORKDIR /workspace

ENTRYPOINT ["/opt/specbank/bin/specbank"]
CMD ["--help"]
