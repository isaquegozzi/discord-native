#!/usr/bin/env bash
# Run via round4/shared/build/with-build-slot.py --owner performance -- bash this-script BASE AFTER
# Both binaries, both workloads, same isolated Xvfb host/viewport/DPR/collector.
set -euo pipefail

if [[ $# != 2 || ! -f "$1" || ! -f "$2" ]]; then
    echo 'Usage: benchmark-round4-performance.sh BASE_BINARY AFTER_BINARY' >&2
    exit 2
fi

base_binary="$(realpath "$1")"
after_binary="$(realpath "$2")"
workspace="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
results="$workspace/work/r4-performance"
mkdir -p "$results"

display=:197
if [[ -e /tmp/.X11-unix/X197 ]]; then
    echo 'Xvfb display :197 already in use; refusing another desktop session' >&2
    exit 2
fi
Xvfb "$display" -screen 0 1400x980x24 -nolisten tcp > "$results/xvfb.log" 2>&1 &
xvfb_pid=$!
trap 'kill "$xvfb_pid" 2>/dev/null || true; wait "$xvfb_pid" 2>/dev/null || true' EXIT
sleep 1
if ! kill -0 "$xvfb_pid" 2>/dev/null; then
    echo 'Isolated Xvfb failed to start' >&2
    exit 2
fi

measure() {
    local label="$1" binary="$2"
    shift 2
    env -u WAYLAND_DISPLAY -u XDG_SESSION_TYPE \
        DISPLAY="$display" WINIT_UNIX_BACKEND=x11 LIBGL_ALWAYS_SOFTWARE=1 \
        python3 -B "$workspace/native-egui/scripts/benchmark-native.py" "$binary" "$@" \
        > "$results/$label-run.json"
    python3 - "$results/$label-run.json" "$results/$label-path.txt" <<'PY'
import json, pathlib, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text())
if not data.get('ram_eligible') or data.get('reasons'):
    raise SystemExit('Benchmark not eligible')
path = pathlib.Path(data['output']).resolve()
pathlib.Path(sys.argv[2]).write_text(str(path) + '\n')
PY
}

measure base-login "$base_binary"
measure after-login "$after_binary"
measure base-protocol "$base_binary" --demo --protocol-load
measure after-protocol "$after_binary" --demo --protocol-load

python3 -B "$workspace/native-egui/scripts/compare-prefs-benchmarks.py" \
    "$(cat "$results/base-login-path.txt")" "$(cat "$results/after-login-path.txt")" \
    --output "$results/login-comparison.json"
python3 -B "$workspace/native-egui/scripts/compare-prefs-benchmarks.py" \
    "$(cat "$results/base-protocol-path.txt")" "$(cat "$results/after-protocol-path.txt")" \
    --output "$results/protocol-comparison.json"
sha256sum "$base_binary" "$after_binary" > "$results/binary-sha256.txt"
zoom_capture="$results/zoom125-compact.png"
# This is a separate offline UI fixture, NOT a fifth CPU/PSS comparison.
# It uses the new zoom parameter without credentials, real devices or a user
# profile, and explicitly fails if the app could not save a real PNG.
env -u WAYLAND_DISPLAY -u XDG_SESSION_TYPE \
    DISPLAY="$display" WINIT_UNIX_BACKEND=x11 LIBGL_ALWAYS_SOFTWARE=1 \
    timeout 25s "$after_binary" --preview-chat friends --preview-size 780x400 \
        --preview-zoom 125 --screenshot "$zoom_capture" \
        > "$results/zoom125-capture.log" 2>&1
python3 - "$zoom_capture" "$results/zoom125-capture.json" <<'PY'
import json, pathlib, struct, sys
path = pathlib.Path(sys.argv[1])
raw = path.read_bytes()
if not raw.startswith(b'\x89PNG\r\n\x1a\n') or raw[12:16] != b'IHDR':
    raise SystemExit('Offline 125% zoom screenshot is missing or not a PNG')
width, height = struct.unpack('>II', raw[16:24])
if not (600 <= width <= 1200 and 300 <= height <= 900):
    raise SystemExit(f'Unexpected zoom screenshot bounds: {width}x{height}')
pathlib.Path(sys.argv[2]).write_text(json.dumps({
    'fixture': 'offline-friends-compact-125percent', 'zoom_percent': 125,
    'width_pixels': width, 'height_pixels': height, 'bytes': len(raw),
    'account': False, 'live_media': False,
}, indent=2) + '\n')
PY
echo "Completed eligible offline comparisons under same Xvfb: $results"
