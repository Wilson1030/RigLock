#!/usr/bin/env sh
# RigLock installer for macOS & Linux.
# Works both inside an extracted Release archive and as a one-line remote installer.
set -eu

RIGLOCK_VERSION="${RIGLOCK_VERSION:-v0.1.0}"
RIGLOCK_REPO="${RIGLOCK_REPO:-https://github.com/Wilson1030/riglock}"
RIGLOCK_INSTALL_DIR="${RIGLOCK_INSTALL_DIR:-$HOME/.riglock/app}"

find_python() {
  for cmd in python3 python; do
    if command -v "$cmd" >/dev/null 2>&1; then
      if "$cmd" -B -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" 2>/dev/null; then
        printf '%s' "$cmd"
        return 0
      fi
    fi
  done
  return 1
}

validate_payload() {
  dir="$1"
  [ -f "$dir/init.py" ] && [ -d "$dir/riglock" ]
}

promote_staged_dir() {
  src="$1"
  dest="$2"
  stage_root="$3"

  if ! validate_payload "$src"; then
    echo "Error: Staged RigLock payload is incomplete (missing init.py or riglock/)." >&2
    return 1
  fi
  printf '%s' 'riglock-installer-v1' > "$src/.riglock-managed-install" # CHANGED

  if [ -e "$dest" ]; then
    if [ ! -d "$dest" ]; then
      echo "Error: Destination exists and is not a directory: $dest" >&2
      return 1
    fi
    if ! rmdir "$dest" 2>/dev/null; then # CHANGED
      marker="$dest/.riglock-managed-install" # CHANGED
      if [ ! -f "$marker" ] || [ -L "$marker" ] || ! printf '%s' 'riglock-installer-v1' | cmp -s - "$marker"; then
        echo "Error: Refusing to overwrite non-RigLock directory: $dest" >&2
        return 1
      fi
      backup="$stage_root/backup-prev"
      mv "$dest" "$backup"
      if ! mkdir -p "$(dirname "$dest")" || ! (mv "$src" "$dest" 2>/dev/null || { mkdir -p "$dest" && cp -R "$src"/. "$dest"/; }); then
        rm -rf "$dest" 2>/dev/null || true
        mv "$backup" "$dest" 2>/dev/null || true
        echo "Error: Failed to install RigLock into $dest; restored previous contents." >&2
        return 1
      fi
    else
      mkdir -p "$(dirname "$dest")"
      mv "$src" "$dest" 2>/dev/null || { mkdir -p "$dest" && cp -R "$src"/. "$dest"/; }
    fi
  else
    mkdir -p "$(dirname "$dest")"
    mv "$src" "$dest" 2>/dev/null || { mkdir -p "$dest" && cp -R "$src"/. "$dest"/; }
  fi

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
  exec "$py_bin" -B "$app_dir/init.py" "$@"
}

# Check if running inside an extracted Release archive or cloned repo.
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || pwd)"
if validate_payload "$SCRIPT_DIR"; then
  run_from_dir "$SCRIPT_DIR" "$@"
fi

# Remote one-line installer path: stage into a unique temp directory before touching destination.
echo "Downloading RigLock ($RIGLOCK_VERSION) to $RIGLOCK_INSTALL_DIR..."
STAGE_ROOT="$(mktemp -d)"
trap 'rm -rf "$STAGE_ROOT"' EXIT INT TERM

ARCHIVE_URL="${RIGLOCK_REPO}/releases/download/${RIGLOCK_VERSION}/riglock-${RIGLOCK_VERSION}.tar.gz"

if command -v curl >/dev/null 2>&1; then
  TMP_TGZ="$STAGE_ROOT/riglock.tar.gz"
  EXTRACT_DIR="$STAGE_ROOT/extract"
  if curl -fsSL "$ARCHIVE_URL" -o "$TMP_TGZ" 2>/dev/null; then
    mkdir -p "$EXTRACT_DIR"
    if tar -xzf "$TMP_TGZ" -C "$EXTRACT_DIR" --strip-components=1 2>/dev/null && validate_payload "$EXTRACT_DIR"; then
      promote_staged_dir "$EXTRACT_DIR" "$RIGLOCK_INSTALL_DIR" "$STAGE_ROOT"
      rm -rf "$STAGE_ROOT"
      trap - EXIT INT TERM
      run_from_dir "$RIGLOCK_INSTALL_DIR" "$@"
    fi
  fi
fi

if command -v git >/dev/null 2>&1; then
  CLONE_DIR="$STAGE_ROOT/clone"
  if git clone --depth 1 "$RIGLOCK_REPO" "$CLONE_DIR" && validate_payload "$CLONE_DIR"; then
    promote_staged_dir "$CLONE_DIR" "$RIGLOCK_INSTALL_DIR" "$STAGE_ROOT"
    rm -rf "$STAGE_ROOT"
    trap - EXIT INT TERM
    run_from_dir "$RIGLOCK_INSTALL_DIR" "$@"
  fi
fi

echo "Error: Could not download RigLock release archive or clone repository." >&2
exit 1
