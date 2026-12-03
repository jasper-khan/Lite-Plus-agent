#!/usr/bin/env bash
set -euo pipefail

# Build deployable Lite-Plus-agent (Rust) + sibling nodemgt-runner (Go) binaries,
# matching update.rs asset naming (`Lite-Plus-agent-{goos}-{goarch}[.exe]` and
# `nodemgt-runner-{goos}-{goarch}[.exe]`) plus a ready-to-deploy bundle archive.

GOOS_TARGET=""
GOARCH_TARGET=""
RUST_TARGET=""
VERSION="${LITE_PLUS_AGENT_VERSION:-0.2.2.2}"
REPO="${LITE_PLUS_AGENT_REPO:-nuomiiiii/Lite-Plus-agent}"
OUT_DIR="dist"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --goos) GOOS_TARGET="$2"; shift 2 ;;
    --goarch) GOARCH_TARGET="$2"; shift 2 ;;
    --rust-target) RUST_TARGET="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$GOOS_TARGET" || -z "$GOARCH_TARGET" || -z "$RUST_TARGET" ]]; then
  echo "Usage: $0 --goos <os> --goarch <arch> --rust-target <triple> [--version <ver>] [--repo <owner/repo>] [--out-dir <dir>]" >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXT=""
if [[ "$GOOS_TARGET" == "windows" ]]; then
  EXT=".exe"
fi

AGENT_BIN="Lite-Plus-agent${EXT}"
RUNNER_BIN="nodemgt-runner${EXT}"
AGENT_ASSET="Lite-Plus-agent-${GOOS_TARGET}-${GOARCH_TARGET}${EXT}"
RUNNER_ASSET="nodemgt-runner-${GOOS_TARGET}-${GOARCH_TARGET}${EXT}"

mkdir -p "$ROOT_DIR/$OUT_DIR"
STAGE_DIR="$ROOT_DIR/$OUT_DIR/stage-${GOOS_TARGET}-${GOARCH_TARGET}"
mkdir -p "$STAGE_DIR"

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"

echo "==> Building Rust Lite-Plus-agent (${RUST_TARGET}, version=${VERSION}, repo=${REPO})"
(
  cd "$ROOT_DIR"
  export LITE_PLUS_AGENT_VERSION="$VERSION"
  export LITE_PLUS_AGENT_REPO="$REPO"
  cargo build --release --locked --target "$RUST_TARGET" --bin Lite-Plus-agent
)
cp "${TARGET_DIR}/${RUST_TARGET}/release/${AGENT_BIN}" "$ROOT_DIR/$OUT_DIR/${AGENT_ASSET}"
cp "${TARGET_DIR}/${RUST_TARGET}/release/${AGENT_BIN}" "$STAGE_DIR/${AGENT_BIN}"

echo "==> Building Go nodemgt-runner (${GOOS_TARGET}/${GOARCH_TARGET})"
(
  cd "$ROOT_DIR/nodemgt-runner"
  export CGO_ENABLED=0
  export GOOS="$GOOS_TARGET"
  export GOARCH="$GOARCH_TARGET"
  go build -tags with_quic,with_utls -trimpath -ldflags="-s -w" -o "_runner_tmp${EXT}" .
)
mv "$ROOT_DIR/nodemgt-runner/_runner_tmp${EXT}" "$ROOT_DIR/$OUT_DIR/${RUNNER_ASSET}"
cp "$ROOT_DIR/$OUT_DIR/${RUNNER_ASSET}" "$STAGE_DIR/${RUNNER_BIN}"

if [[ "$GOOS_TARGET" != "windows" ]]; then
  chmod +x "$ROOT_DIR/$OUT_DIR/${AGENT_ASSET}" "$ROOT_DIR/$OUT_DIR/${RUNNER_ASSET}" \
           "$STAGE_DIR/${AGENT_BIN}" "$STAGE_DIR/${RUNNER_BIN}"
fi

if [[ "$GOOS_TARGET" == "windows" ]]; then
  BUNDLE_NAME="Lite-Plus-agent-bundle-${GOOS_TARGET}-${GOARCH_TARGET}.zip"
  BUNDLE_PATH="$ROOT_DIR/$OUT_DIR/${BUNDLE_NAME}"
  rm -f "$BUNDLE_PATH"
  if command -v zip >/dev/null 2>&1; then
    (cd "$STAGE_DIR" && zip -q "$BUNDLE_PATH" "$AGENT_BIN" "$RUNNER_BIN")
  elif command -v powershell.exe >/dev/null 2>&1; then
    WIN_STAGE="$(cygpath -w "$STAGE_DIR" 2>/dev/null || echo "$STAGE_DIR")"
    WIN_BUNDLE="$(cygpath -w "$BUNDLE_PATH" 2>/dev/null || echo "$BUNDLE_PATH")"
    powershell.exe -NoProfile -Command "Compress-Archive -Path '${WIN_STAGE}\\${AGENT_BIN}','${WIN_STAGE}\\${RUNNER_BIN}' -DestinationPath '${WIN_BUNDLE}' -Force"
  else
    echo "Neither zip nor powershell.exe found to package Windows bundle" >&2
    exit 1
  fi
else
  BUNDLE_NAME="Lite-Plus-agent-bundle-${GOOS_TARGET}-${GOARCH_TARGET}.tar.gz"
  BUNDLE_PATH="$ROOT_DIR/$OUT_DIR/${BUNDLE_NAME}"
  tar -czf "$BUNDLE_PATH" -C "$STAGE_DIR" "$AGENT_BIN" "$RUNNER_BIN"
fi

# Remove staged copies explicitly (avoid recursive rm)
rm -f "$STAGE_DIR/${AGENT_BIN}" "$STAGE_DIR/${RUNNER_BIN}"
rmdir "$STAGE_DIR"

SUM_FILE="$ROOT_DIR/$OUT_DIR/SHA256SUMS-${GOOS_TARGET}-${GOARCH_TARGET}.txt"
(
  cd "$ROOT_DIR/$OUT_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$AGENT_ASSET" "$RUNNER_ASSET" "$BUNDLE_NAME" > "$SUM_FILE"
  else
    shasum -a 256 "$AGENT_ASSET" "$RUNNER_ASSET" "$BUNDLE_NAME" > "$SUM_FILE"
  fi
)

echo "==> Built artifacts in $OUT_DIR:"
ls -lh "$ROOT_DIR/$OUT_DIR/${AGENT_ASSET}" "$ROOT_DIR/$OUT_DIR/${RUNNER_ASSET}" "$BUNDLE_PATH" "$SUM_FILE"
