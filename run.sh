#!/usr/bin/env bash
# Start KSC as the current (non-root) user. Options: --stop, --restart, --reset-password
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] && { echo "Do not run KSC as root. Run ./run.sh as a normal user."; exit 1; }
[ -x .venv/bin/python ] || { echo "Run ./install.sh first."; exit 1; }
compgen -G ".venv/lib/python*/site-packages/mcp" >/dev/null || { echo "New dependencies since your last install. Run ./install.sh again."; exit 1; }
command -v flock >/dev/null || { echo "flock is missing. Install the util-linux package."; exit 1; }
# A development build never opens (or restarts) the installed release by accident: own data folder, own port.
case "$(cat VERSION)" in *-dev) export KSC_DATA="${KSC_DATA:-$HOME/.local/share/ksc-dev}" KSC_PORT="${KSC_PORT:-8010}" ;; esac
DATA="${KSC_DATA:-$HOME/.local/share/ksc}"; mkdir -p "$DATA"; PID="$DATA/ksc.pid"
running() { [ -f "$DATA/ksc.lock" ] && ! flock -n "$DATA/ksc.lock" true; }  # the lock, not the number: after a reboot that may be any program
case "${1:-}" in
  --reset-password) exec .venv/bin/python -m ksc --reset-password ;;
  --stop|--restart)
    if running; then
      kill "$(cat "$PID" 2>/dev/null)" 2>/dev/null || { echo "KSC is running, but its process number is not known. Close the terminal it runs in."; exit 1; }
      for _ in $(seq 60); do running || break; sleep 0.25; done  # shutdown stops running tools first (up to ~12s)
      running && { echo "KSC is still stopping (pid $(cat "$PID" 2>/dev/null)). Try again in a moment."; exit 1; }
      echo "KSC stopped."
    fi; rm -f "$PID"
    [ "$1" = --stop ] && exit 0 ;;
  "") ;;
  *) echo "usage: ./run.sh [--stop|--restart|--reset-password]"; exit 2 ;;
esac
case "${1:-}" in
  "") if running; then echo "KSC is already running (pid $(cat "$PID")). Use ./run.sh --restart"; exit 0; fi ;;
esac
exec .venv/bin/python -m ksc
