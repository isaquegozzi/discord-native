#!/usr/bin/env bash
set -euo pipefail
script_path=$(readlink -f -- "$0")
helper_dir=$(cd -- "$(dirname -- "$script_path")" && pwd -P)
project_dir=$(cd -- "$helper_dir/.." && pwd -P)
case "${1:-build}" in
  build|test) ;;
  *) printf 'Usage: %s [build|test]\n' "$0" >&2; exit 2 ;;
esac
if [[ "$#" -gt 1 ]]; then
  printf 'Usage: %s [build|test]\n' "$0" >&2
  exit 2
fi
context_tool="$project_dir/native-egui/scripts/coordinated-build.py"
if python3 "$context_tool" --project "$project_dir" --script "$script_path" -- "$@"; then
  :
else
  context_status=$?
  if [[ "$context_status" -eq 75 ]]; then
    exec python3 "$context_tool" --dispatch --project "$project_dir" --script "$script_path" -- "$@"
  fi
  exit "$context_status"
fi
if [[ "${1:-build}" == build && "${CAPTCHA_HELPER_INSTALL:-1}" != 0 ]]; then
  output="$project_dir/discord-captcha-helper"
  if [[ ( -e "$output" || -L "$output" ) && ! -f "$output" ]]; then
    printf 'Cannot publish over a non-file: %s\n' "$output" >&2
    exit 1
  fi
fi
export CARGO_HOME="${CARGO_HOME:-$project_dir/work/native-egui/cargo-home}"
export CARGO_TARGET_DIR="${CAPTCHA_CARGO_TARGET_DIR:-${CARGO_TARGET_DIR:-$project_dir/work/captcha-helper/target}}"
cargo_bin=${CARGO_BIN:-}
if [[ -z "$cargo_bin" ]]; then
  if [[ -x "$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo" ]]; then
    cargo_bin="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo"
  else
    cargo_bin=$(command -v cargo)
  fi
fi
export PATH="$(dirname -- "$cargo_bin"):$PATH"
"$cargo_bin" "${1:-build}" --release --locked --manifest-path "$helper_dir/Cargo.toml"
if [[ "${1:-build}" == build && "${CAPTCHA_HELPER_INSTALL:-1}" != 0 ]];then
 next_binary=$(mktemp "$project_dir/.discord-captcha-helper.next.XXXXXX")
 trap 'rm -f -- "$next_binary"' EXIT
 install -m 755 -- "$CARGO_TARGET_DIR/release/discord-captcha-helper" "$next_binary"
 mv -fT -- "$next_binary" "$project_dir/discord-captcha-helper"
fi
