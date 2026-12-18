#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")"

PYTHON=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
        "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
        PYTHON="$candidate"
        break
    fi
done

if [ -z "$PYTHON" ]; then
    echo "Python 3.11+ tidak ditemukan. Pasang dulu, lalu coba lagi." >&2
    exit 1
fi

if [ ! -x ".venv/bin/python" ]; then
    "$PYTHON" -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[analysis]"

printf '\nRevSolve siap dipakai.\nJalankan: ./revsolve.sh --help\n'
