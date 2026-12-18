#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)

if [ -x "$SCRIPT_DIR/.venv/bin/revsolve" ]; then
    exec "$SCRIPT_DIR/.venv/bin/revsolve" "$@"
fi

echo "RevSolve belum terpasang. Jalankan sh install.sh dulu." >&2
exit 1
