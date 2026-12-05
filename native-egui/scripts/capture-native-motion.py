#!/usr/bin/env python3
"""Capture actual egui motion on an isolated, offline X11 demo window.

The demo contains synthetic data and never connects to an official account.
Only this script's child Xvfb and demo process are controlled or terminated.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time


def run(args: list[str], env: dict[str, str], timeout: float = 10) -> str:
    return subprocess.check_output(args, env=env, text=True, timeout=timeout).strip()


def main(binary: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    display = ':146'
    if Path('/tmp/.X11-unix/X146').exists():
        raise RuntimeError('X146 is occupied; will not interact with an existing session')
    env = os.environ.copy()
    env.pop('WAYLAND_DISPLAY', None)
    env.pop('WAYLAND_SOCKET', None)
    env.update(DISPLAY=display, WINIT_UNIX_BACKEND='x11',
               XDG_SESSION_TYPE='x11', LIBGL_ALWAYS_SOFTWARE='1',
               WINIT_X11_SCALE_FACTOR='1', GDK_BACKEND='x11')
    xvfb = subprocess.Popen(['Xvfb', display, '-screen', '0', '1280x900x24',
                             '-nolisten', 'tcp'], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    app = None
    try:
        for _ in range(30):
            if Path('/tmp/.X11-unix/X146').exists():
                break
            time.sleep(0.1)
        else:
            raise RuntimeError('private Xvfb did not start')

        app = subprocess.Popen([str(binary), '--demo'], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        window = None
        for _ in range(60):
            if app.poll() is not None:
                raise RuntimeError(f'offline demo exited {app.returncode}')
            try:
                matches = run(['xdotool', 'search', '--onlyvisible', '--pid', str(app.pid)], env).splitlines()
                if matches:
                    window = matches[-1]
                    break
            except subprocess.CalledProcessError:
                pass
            time.sleep(0.1)
        if not window:
            raise RuntimeError('offline demo X11 window not found')
        run(['xdotool', 'windowmove', window, '0', '0'], env)
        run(['xdotool', 'windowsize', window, '1100', '760'], env)
        run(['xdotool', 'mousemove', '700', '400'], env)
        time.sleep(1.0)
        manifest = []

        def capture(phase: str, index: int) -> None:
            name = f'rail-{phase}-{index:02d}.png'
            path = dest / name
            if path.exists():
                raise RuntimeError(f'will not overwrite {path}')
            run(['import', '-window', window, str(path)], env, timeout=15)
            manifest.append({'phase': phase, 'frame': index, 'file': name,
                             'at_monotonic_ms': round(time.monotonic() * 1000)})

        capture('idle', 0)
        # Hover an unselected guild. Selected entries deliberately keep their
        # full-height active indicator and would hide the entry/exit motion.
        run(['xdotool', 'mousemove', '32', '145'], env)
        for n in range(6):
            capture('enter', n)
            time.sleep(0.035)
        run(['xdotool', 'mousemove', '700', '400'], env)
        for n in range(6):
            capture('exit', n)
            time.sleep(0.035)
        frames = [str(dest / point['file']) for point in manifest]
        run(['magick', '-delay', '10', '-loop', '0', *frames,
             str(dest / 'rail-motion-native.gif')], env, timeout=35)

        # Five cropped samples on one readable canvas, labeled by observed phase.
        picks = [0, 1, 4, 7, 11]
        samples = []
        for i, pick in enumerate(picks):
            path = dest / f'sample-{i:02}.png'
            run(['magick', frames[pick], '-crop', '130x230+0+45', '+repage',
                 '-background', '#202127', '-gravity', 'north', '-splice', '0x26',
                 '-fill', 'white', '-pointsize', '12', '-annotate', '+0+4',
                 f"{manifest[pick]['phase']} {manifest[pick]['frame']}",
                 str(path)], env, timeout=20)
            samples.append(str(path))
        run(['magick', 'montage', *samples, '-tile', '5x1', '-geometry', '+0+0',
             str(dest / 'rail-motion-native-contact-sheet.png')], env, timeout=30)
        (dest / 'capture-manifest.json').write_text(json.dumps({
            'mode': 'offline demo only', 'real_account': False,
            'renderer': 'real Native egui on isolated Xvfb',
            'screen': '1100x760', 'frames': manifest,
            'note': 'Capture timestamps include screenshot overhead; not a 60 FPS timing measurement.'
        }, indent=2) + '\n')
    finally:
        if app and app.poll() is None:
            app.terminate()
            try:
                app.wait(timeout=5)
            except subprocess.TimeoutExpired:
                app.kill()
                app.wait()
        xvfb.terminate()
        try:
            xvfb.wait(timeout=5)
        except subprocess.TimeoutExpired:
            xvfb.kill()
            xvfb.wait()


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: capture-native-motion.py BIN OUTPUT_DIR')
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
