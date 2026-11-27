#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
OS="$(uname -s)"
ARCH="$(uname -m)"

if [[ "$OS" != "Linux" ]]; then
  echo "OPENRADAR installer currently supports Linux; detected: $OS" >&2
  exit 1
fi
case "$ARCH" in
  x86_64|aarch64|arm64) ;;
  *) echo "Unsupported architecture: $ARCH (supported: x86_64, aarch64/arm64)" >&2; exit 1 ;;
esac

if ! command -v cargo >/dev/null 2>&1; then
  echo "Rust/Cargo is required to build OPENRADAR." >&2
  echo "On Arch Linux: sudo pacman -S --needed base-devel rust" >&2
  exit 1
fi
if ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1; then
  echo "A C compiler is required to build bundled SQLite. On Arch Linux: sudo pacman -S --needed base-devel" >&2
  exit 1
fi

INSTALL_ROOT="${OPENRADAR_INSTALL_ROOT:-$HOME/.local}"
DATA_DIR="${OPENRADAR_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/openradar}"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/openradar"
mkdir -p "$INSTALL_ROOT/bin" "$DATA_DIR" "$CONFIG_DIR"

printf 'Building OPENRADAR for %s/%s...\n' "$OS" "$ARCH"
(cd "$PROJECT_DIR" && cargo install --locked --path . --root "$INSTALL_ROOT" --force)
"$INSTALL_ROOT/bin/openradar" --db "$DATA_DIR/openradar.db" init

printf '\nInstalled: %s\n' "$INSTALL_ROOT/bin/openradar"
printf 'Database:  %s/openradar.db\n' "$DATA_DIR"
printf 'Config:    %s (reserved for future local settings)\n' "$CONFIG_DIR"
case ":${PATH}:" in *":$INSTALL_ROOT/bin:"*) ;; *) echo "Add $INSTALL_ROOT/bin to PATH to run: openradar" ;; esac
printf '\nOptional tools detected (not invoked beyond fixed version checks):\n'
for tool in nmap nuclei curl openssl jq git; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf '  %-10s installed\n' "$tool"
  else
    printf '  %-10s missing (optional; not used by this release)\n' "$tool"
  fi
done
