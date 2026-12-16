#!/usr/bin/env bash
set -u

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

python_command=()
probe_python() {
  local executable_path
  executable_path="$(command -v "$1" 2>/dev/null || true)"
  if [[ -z "$executable_path" || "$executable_path" == *"/WindowsApps/"* ]]; then
    return 1
  fi
  shift
  "$executable_path" "$@" -c \
    'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 3)' \
    >/dev/null 2>&1
}

if probe_python python3; then
  python_command=("$(command -v python3)")
elif probe_python py -3; then
  python_command=("$(command -v py)" "-3")
elif probe_python python; then
  python_command=("$(command -v python)")
else
  printf '%s\n' \
    'AIxSec requires a working Python 3.9 or newer.' \
    'Azure Cloud Shell normally includes Python.' \
    'On Windows, install Python with: winget install --id Python.Python.3.13 --exact' \
    'Then reopen the terminal and run: python --version' >&2
  exit 2
fi

"${python_command[@]}" "$script_dir/aixsec/__main__.py" "$@"
exit $?
