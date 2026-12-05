#!/usr/bin/env bash
set -euo pipefail
script_path=$(readlink -f -- "$0")
source_dir=$(cd -- "$(dirname -- "$script_path")/.." && pwd -P)
project_dir=$(cd -- "$source_dir/.." && pwd -P)
case "${1:-build}" in
  build|test) ;;
  *) printf 'Usage: %s [build|test]\n' "$0" >&2; exit 2 ;;
esac
if [[ "$#" -gt 1 ]]; then
  printf 'Usage: %s [build|test]\n' "$0" >&2
  exit 2
fi
context_tool="$source_dir/scripts/coordinated-build.py"
if python3 "$context_tool" --project "$project_dir" --script "$script_path" -- "$@"; then
  :
else
  context_status=$?
  if [[ "$context_status" -eq 75 ]]; then
    exec python3 "$context_tool" --dispatch --project "$project_dir" --script "$script_path" -- "$@"
  fi
  exit "$context_status"
fi
if [[ "${1:-build}" == build ]]; then
  for output in "$project_dir/discord-native-egui" "$project_dir/discord-captcha-helper"; do
    if [[ ( -e "$output" || -L "$output" ) && ! -f "$output" ]]; then
      printf 'Cannot publish over a non-file: %s\n' "$output" >&2
      exit 1
    fi
  done
fi
export CARGO_HOME="${CARGO_HOME:-$project_dir/work/native-egui/cargo-home}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$project_dir/work/native-egui/target}"
export DAVE_NATIVE_PREFIX="${DAVE_NATIVE_PREFIX:-$project_dir/native-deps/libdave}"
cargo_bin=${CARGO_BIN:-}
if [[ -z "$cargo_bin" ]]; then
  if [[ -x "$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo" ]]; then
    cargo_bin="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo"
  else
    cargo_bin=$(command -v cargo)
  fi
fi
export PATH="$(dirname -- "$cargo_bin"):$PATH"
mkdir -p "$CARGO_HOME" "$CARGO_TARGET_DIR"
if [[ "${1:-}" == "test" ]]; then
  "$project_dir/captcha-helper/build-helper.sh" test
  export DAVE_TEST_FIXTURES=1
  exec "$cargo_bin" test --release --locked --manifest-path "$source_dir/Cargo.toml" -- --test-threads=1
fi
unset DAVE_TEST_FIXTURES
CAPTCHA_HELPER_INSTALL=0 "$project_dir/captcha-helper/build-helper.sh" build
"$cargo_bin" build --release --locked --manifest-path "$source_dir/Cargo.toml"
# Stage both outputs after both builds succeed. Each final rename is atomic;
# two path replacements are not a crash-atomic transaction.
next_binary=$(mktemp "$project_dir/.discord-native-egui.next.XXXXXX")
next_helper=""
trap 'rm -f -- "$next_binary"; if [[ -n "$next_helper" ]]; then rm -f -- "$next_helper"; fi' EXIT
next_helper=$(mktemp "$project_dir/.discord-captcha-helper.next.XXXXXX")
helper_target=${CAPTCHA_CARGO_TARGET_DIR:-$CARGO_TARGET_DIR}
install -m 755 -- "$CARGO_TARGET_DIR/release/discord-native-egui" "$next_binary"
install -m 755 -- "$helper_target/release/discord-captcha-helper" "$next_helper"
mv -fT -- "$next_helper" "$project_dir/discord-captcha-helper"
mv -fT -- "$next_binary" "$project_dir/discord-native-egui"
