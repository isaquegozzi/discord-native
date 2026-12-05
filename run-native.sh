#!/bin/sh
set -eu
script_path=$(readlink -f -- "$0")
output_dir=$(CDPATH= cd -- "$(dirname -- "$script_path")" && pwd)
# The normal --live launcher on this developer workstation can reuse the
# existing *public* Native pin/audience automatically. Never source oauth.env
# or place SERVICE_OAUTH_CLIENT_SECRET into the desktop client environment.
# The helper validates protected files and checks the loopback issuer first.
state_root=${XDG_STATE_HOME:-"$HOME/.local/state"}
if [ "$#" -eq 1 ] && [ "$1" = '--live' ] \
    && [ -z "${DISCORD_NATIVE_SIGNALLING_URL:-}" ] \
    && [ -z "${DISCORD_NATIVE_ISSUER_PUBLIC_KEY:-}" ] \
    && [ -z "${DISCORD_NATIVE_ISSUER_AUDIENCE:-}" ] \
    && [ -d "$state_root/discord-native/issuer" ]; then
    exec python3 "$output_dir/native-egui/scripts/native-issuer-local.py" client
fi
exec "$output_dir/discord-native-egui" "$@"
