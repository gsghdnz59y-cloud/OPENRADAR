#!/usr/bin/env bash
set -euo pipefail

INSTALL_ROOT="${OPENRADAR_INSTALL_ROOT:-$HOME/.local}"
DATA_DIR="${OPENRADAR_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/openradar}"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/openradar"
BINARY="$INSTALL_ROOT/bin/openradar"

cat <<'MENU'
OPENRADAR removal options:
  1. Remove application only (preserve configuration, database, and reports)
  2. Remove application and configuration (preserve database and reports)
  3. Remove everything including configuration, database, backups, and reports
  q. Cancel
MENU
read -r -p 'Choose [1/2/3/q]: ' choice
case "$choice" in
  1)
    rm -f -- "$BINARY"
    echo "Application binary removed. Data and configuration preserved."
    ;;
  2)
    rm -f -- "$BINARY"
    if [[ -d "$CONFIG_DIR" ]]; then rm -r -- "$CONFIG_DIR"; fi
    echo "Application and configuration removed. Data and reports preserved at $DATA_DIR."
    ;;
  3)
    echo "This permanently removes:"
    printf '  %s\n  %s\n  %s\n' "$BINARY" "$CONFIG_DIR" "$DATA_DIR"
    read -r -p 'Type DELETE-OPENRADAR-DATA to confirm: ' confirm
    if [[ "$confirm" != "DELETE-OPENRADAR-DATA" ]]; then
      echo "Confirmation did not match; nothing was removed."
      exit 1
    fi
    rm -f -- "$BINARY"
    [[ ! -d "$CONFIG_DIR" ]] || rm -r -- "$CONFIG_DIR"
    [[ ! -d "$DATA_DIR" ]] || rm -r -- "$DATA_DIR"
    echo "Application, configuration, and workspace data removed."
    ;;
  q|Q) echo "Cancelled; nothing was removed." ;;
  *) echo "Invalid choice; nothing was removed." >&2; exit 2 ;;
esac
