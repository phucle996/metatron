#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MODE="${1:---all}"

check_hygiene() {
  echo "==> [Hygiene] Checking clippy allows, core purity, and SDK isolation"
  if grep -rn "allow(clippy::" bins/ crates/ sdk/metatron-client/src/ >/dev/null 2>&1; then
    echo "FAIL: Found forbidden #[allow(clippy::...)]"
    grep -rn "allow(clippy::" bins/ crates/ sdk/metatron-client/src/
    exit 1
  fi
  if grep -rni "velda" sdk/ >/dev/null 2>&1; then
    echo "FAIL: Found forbidden velda reference in sdk/"
    grep -rni "velda" sdk/
    exit 1
  fi
  echo "OK: Hygiene checks clean"
}

run_rust_checks() {
  echo "==> [Format] cargo fmt --all -- --check"
  cargo fmt --all -- --check

  echo "==> [Clippy] cargo clippy --workspace --all-targets --all-features -- -D warnings"
  cargo clippy --workspace --all-targets --all-features -- -D warnings

  echo "==> [Tier 1] Unit tests across core/mem/wal/engine/backup/identity/config/obs/wire/ctl"
  cargo test --workspace --exclude metatron-sim --exclude metatron-server

  echo "==> [Tier 2] Deterministic Simulation Testing (metatron-sim)"
  cargo test -p metatron-sim

  echo "==> [Tier 3] Live Server E2E Suite (metatron-server)"
  cargo test -p metatron-server
}

run_sdk_checks() {
  echo "==> [SDK] Native Rust client + C ABI + Clippy"
  (
    cd "$ROOT_DIR/sdk/metatron-client"
    cargo fmt -- --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo build --release
  )
  echo "==> [SDK] Rust binding"
  (
    cd "$ROOT_DIR/sdk/bindings/rust"
    cargo clippy --all-targets -- -D warnings
  )
  if command -v go >/dev/null 2>&1; then
    echo "==> [SDK] Pure-Go MTR1 client (CGO_ENABLED=0)"
    (cd "$ROOT_DIR/sdk/go" && CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test ./...)
    echo "==> [SDK] Go CGO binding"
    (cd "$ROOT_DIR/sdk/bindings/go" && go vet ./... && go test ./...)
  fi
  if command -v zig >/dev/null 2>&1; then
    echo "==> [SDK] Zig binding"
    (cd "$ROOT_DIR/sdk/bindings/zig" && zig build test)
  fi
  if command -v python3 >/dev/null 2>&1; then
    echo "==> [SDK] Python binding"
    python3 -m py_compile "$ROOT_DIR/sdk/bindings/python/metatron_sdk/__init__.py"
  fi
  if command -v node >/dev/null 2>&1; then
    echo "==> [SDK] Node binding"
    node --check "$ROOT_DIR/sdk/bindings/node/index.js"
  fi
}

case "$MODE" in
  --rust)
    check_hygiene
    run_rust_checks
    ;;
  --sdk)
    check_hygiene
    run_sdk_checks
    ;;
  --all)
    check_hygiene
    run_rust_checks
    run_sdk_checks
    ;;
  *)
    echo "Usage: $0 [--all|--rust|--sdk]"
    exit 1
    ;;
esac

echo "==> ALL METATRON CHECKS PASSED"
