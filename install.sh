#!/usr/bin/env sh
# RigLock installer for macOS & Linux.
# Works both inside an extracted Release archive and as a one-line remote installer.
set -eu

RIGLOCK_VERSION="${RIGLOCK_VERSION:-v0.1.0}"
RIGLOCK_REPO="${RIGLOCK_REPO:-https://github.com/riglock/riglock}"
RIGLOCK_INSTALL_DIR="${RIGLOCK_INSTALL_DIR:-$HOME/.riglock/app}"

find_python() {
  for cmd in python3 python; do
    if command -v "$cmd" >/dev/null 2>&1; then
      if "$cmd" -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" 2>/dev/null; then
        printf '%s' "$cmd"
        return 0
      fi
    fi
  done
  return 1
}

run_from_dir() {
  app_dir="$1"
  shift
  if command -v node >/dev/null 2>&1 && [ -f "$app_dir/bin/riglock.js" ] && [ -d "$app_dir/dist" ] && [ -d "$app_dir/node_modules" ]; then
    exec node "$app_dir/bin/riglock.js" init "$@"
  fi
  py_bin="$(find_python || true)"
  if [ -z "$py_bin" ]; then
    echo "Error: Python 3.10+ is required. Install Python 3.10+ and re-run." >&2
    exit 1
  fi
  exec "$py_bin" "$app_dir/init.py" "$@"
}

# Check if running inside an extracted Release archive or cloned repo.
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || pwd)"
if [ -f "$SCRIPT_DIR/init.py" ] && [ -d "$SCRIPT_DIR/riglock" ]; then
  run_from_dir "$SCRIPT_DIR" "$@"
fi

# Remote one-line installer path: download release tarball or clone repository.
echo "Downloading RigLock ($RIGLOCK_VERSION) to $RIGLOCK_INSTALL_DIR..."
mkdir -p "$RIGLOCK_INSTALL_DIR"
ARCHIVE_URL="${RIGLOCK_REPO}/releases/download/${RIGLOCK_VERSION}/riglock-${RIGLOCK_VERSION}.tar.gz"

if command -v curl >/dev/null 2>&1; then
  TMP_TGZ="$(mktemp)"
  if curl -fsSL "$ARCHIVE_URL" -o "$TMP_TGZ" 2>/dev/null; then
    tar -xzf "$TMP_TGZ" -C "$RIGLOCK_INSTALL_DIR" --strip-components=1
    rm -f "$TMP_TGZ"
    run_from_dir "$RIGLOCK_INSTALL_DIR" "$@"
  fi
  rm -f "$TMP_TGZ"
fi

if command -v git >/dev/null 2>&1; then
  rm -rf "$RIGLOCK_INSTALL_DIR"
  git clone --depth 1 "$RIGLOCK_REPO" "$RIGLOCK_INSTALL_DIR"
  run_from_dir "$RIGLOCK_INSTALL_DIR" "$@"
fi

echo "Error: Could not download RigLock release archive or clone repository." >&2
exit 1
